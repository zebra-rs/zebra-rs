#!/bin/sh
# Delete every VRF device of the network namespace this is run in.
#
#   vrf_devices_del.sh
#
# For a scenario that starts from a namespace with no VRF device,
# whatever the scenarios before it left: `ip link del` of a device that
# is not there fails, so the devices are found first.
for dev in $(ip -o link show type vrf | awk -F': ' '{print $2}'); do
    ip link del "$dev" || exit 1
done
