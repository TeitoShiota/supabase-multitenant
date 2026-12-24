import type { InspectedContainer } from '../../src/lib/data-path-guard'

/**
 * A /proc/self/mountinfo as the container described by `container` would see it: Docker's own
 * /etc files, the root overlay, and one line per entry of `Mounts` and `HostConfig.Tmpfs`.
 */
export function mountinfoFor(id: string, container: InspectedContainer | Error): string {
  const lines = [
    '1 2 0:3 / / rw - overlay overlay rw',
    `4 2 8:1 /var/lib/docker/containers/${id}/hostname /etc/hostname rw - ext4 /dev/sda1 rw`,
  ]
  if (container instanceof Error) return lines.join('\n') + '\n'
  for (const m of container.Mounts ?? []) {
    if (typeof m?.Destination === 'string') lines.push(`9 2 8:1 / ${m.Destination.replace(/ /g, '\\040')} rw - ext4 /dev/sda1 rw`)
  }
  const tmpfs = container.HostConfig?.Tmpfs
  if (tmpfs && typeof tmpfs === 'object') {
    for (const p of Object.keys(tmpfs)) lines.push(`9 2 0:60 / ${p} rw - tmpfs tmpfs rw`)
  }
  return lines.join('\n') + '\n'
}
