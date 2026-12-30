# An edited set reaches every policy that uses it

## Overview

As a network operator
I want an edit of a prefix-set or a community set to take effect in each
policy that uses the set, also through a `call` and in a `set` action
So that a prefix I take out of a set is not let in any longer, wherever
the set is used.

A policy has its sets, and the policies it calls, looked up at the
commit. When a set alone was edited, the policies with a `match` or a
`set community` on it were looked up anew, and two kinds were not: a
policy that calls one of them, and a policy that uses the set in
`set ext-community` or `set large-community`. They ran with the old set
until the policy itself was edited.

## Test Topology

```
  ┌─────────────────────────────────────────┐
  │                   br0                   │
  └─────────────┬───────────────┬───────────┘
                │               │
           ┌────┴────┐     ┌────┴────┐
           │   z1    │     │   z2    │
           │ AS65001 │     │ AS65002 │
           │192.168. │     │192.168. │
           │  0.1/24 │     │  0.2/24 │
           └─────────┘     └─────────┘
```

## Config Files

- z1.yaml: originates 10.0.0.1/32 and 10.0.0.2/32.
- z2-call-first.yaml: the inbound policy CALLER calls CALLEE, which
  matches a prefix-set with 10.0.0.1/32.
- z2-call-both.yaml, z2-call-second.yaml: only the prefix-set differs.
- z2-stamp.yaml: the inbound policy stamps rt:65002:100 and 65002:1:100
  from two sets.
- z2-stamp-ext.yaml, z2-stamp-large.yaml: only the one set differs.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| The called policy lets in what is in its prefix-set | |
| A prefix added to the set of the called policy is let in | |
| A prefix taken out of the set of the called policy is refused | |
| An edited ext-community-set is stamped as it is now | |
| An edited large-community-set is stamped as it is now | |
| Teardown topology | |
