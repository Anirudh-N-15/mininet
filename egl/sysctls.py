"""Record the kernel settings that change the results, so every run is
reproducible and the paper can report them.

    python3 -m egl.sysctls results/eval/<run>_sysctls.json

Why each one matters here:
  tcp_syncookies     cookies on/off changes who survives a SYN flood; the
                     mitigation numbers must state which was used.
  icmp_ratelimit     caps how many ICMP errors/s the kernel emits. A UDP flood
                     is seen through server ICMP port-unreachables, so if the
                     cap is below the flood rate the evidence denominator
                     under-counts. The completion ratio still collapses, but we
                     report the cap so the effect is on the record.
  icmp_msgs_per_sec  newer global ICMP cap (may be absent on older kernels).
  tcp_no_metrics_save  when 0, Linux remembers a client and treats it as known;
                     step 5 sets 1 so every visitor looks new.
  somaxconn / tcp_max_syn_backlog  the accept and half-open queue sizes behind
                     the 511 backlog story in the results.
"""

import json
import sys

KEYS = (
    "net.ipv4.tcp_syncookies",
    "net.ipv4.icmp_ratelimit",
    "net.ipv4.icmp_msgs_per_sec",
    "net.ipv4.icmp_msgs_burst",
    "net.ipv4.tcp_no_metrics_save",
    "net.ipv4.tcp_max_syn_backlog",
    "net.ipv4.tcp_synack_retries",
    "net.core.somaxconn",
)


def _read(key):
    """Read one sysctl via /proc/sys; None if the key is absent on this kernel."""
    path = "/proc/sys/" + key.replace(".", "/")
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return None


def collect(keys=KEYS):
    return {k: _read(k) for k in keys}


def main():
    data = collect()
    text = json.dumps(data, indent=2)
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    sys.stderr.write(text + "\n")


if __name__ == "__main__":
    main()
