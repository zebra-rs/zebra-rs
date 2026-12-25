use super::*;
use tokio::time::advance;

const MS: Duration = Duration::from_millis(1);

/// The first losses are free, then the wait doubles up to a minute. It is
/// over at the turn, not when its time has come.
#[tokio::test(start_paused = true)]
async fn the_wait_doubles_up_to_a_minute() {
    let mut d = Damping::default();
    for _ in 0..3 {
        d.lost(1);
        assert!(!d.waits(&1));
        assert_eq!(d.next_turn(), None);
    }
    for secs in [1, 2, 4, 8, 16, 32, 60, 60] {
        d.lost(1);
        assert!(d.waits(&1));
        let wait = Duration::from_secs(secs);
        assert_eq!(d.next_turn(), Some(Instant::now() + wait));
        advance(wait - MS).await;
        assert!(d.end_waits().is_empty(), "{secs} s: not yet");
        advance(MS).await;
        assert!(d.waits(&1));
        assert_eq!(d.end_waits(), [1], "{secs} s");
        assert!(!d.waits(&1));
        assert_eq!(d.next_turn(), None);
    }
    assert!(!d.waits(&2), "another path");
}

/// Three minutes without a loss, and the next ones are free again. The
/// records of other paths that old go too.
#[tokio::test(start_paused = true)]
async fn losses_long_ago_are_forgotten() {
    let mut d = Damping::default();
    d.lost(2);
    for _ in 0..3 {
        d.lost(1);
    }
    advance(FORGET).await;
    for _ in 0..3 {
        d.lost(1);
        assert!(!d.waits(&1));
    }
    assert_eq!(d.paths.keys().collect::<Vec<_>>(), [&1]);
    d.lost(1);
    assert!(d.waits(&1));
}

/// A path that waits loses nothing, and one that goes takes its losses and
/// its wait with it.
#[tokio::test(start_paused = true)]
async fn a_path_that_is_gone_does_not_wait() {
    let mut d = Damping::default();
    for _ in 0..4 {
        d.lost(1);
    }
    let at = d.next_turn();
    d.lost(1);
    assert_eq!(d.next_turn(), at);
    d.forget(&1);
    assert!(!d.waits(&1));
    assert_eq!(d.next_turn(), None);
    d.lost(1);
    assert!(!d.waits(&1));
}

/// Paths whose time comes together go in turns: a few one by one, many in
/// shares, so that ten thousand are through in seconds.
#[tokio::test(start_paused = true)]
async fn waits_that_end_together_end_in_turns() {
    for (paths, first, within) in [(3, 1, 1), (10_000, 1250, 10)] {
        let mut d = Damping::default();
        for key in 0..paths {
            for _ in 0..4 {
                d.lost(key);
            }
        }
        advance(FIRST_WAIT).await;
        let start = Instant::now();
        let mut ended = d.end_waits();
        assert_eq!(ended.len(), first);
        assert!(d.end_waits().is_empty(), "the next turn is later");
        while let Some(at) = d.next_turn() {
            assert_eq!(at, Instant::now() + APART);
            advance(APART).await;
            ended.extend(d.end_waits());
        }
        assert_eq!(ended, (0..paths).collect::<Vec<_>>());
        assert!(start.elapsed() < Duration::from_secs(within), "{paths}");
    }
}

#[tokio::test(start_paused = true)]
async fn clear_returns_the_paths_that_waited() {
    let mut d = Damping::default();
    d.lost(1);
    for _ in 0..4 {
        d.lost(2);
    }
    assert_eq!(d.clear(), [2]);
    assert!(!d.waits(&2));
    assert_eq!(d.next_turn(), None);
}
