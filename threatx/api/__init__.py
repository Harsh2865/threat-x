"""Read-only HTTP surface over what a detection run produced.

This sits on the SOC side of Boundary B, not inside the enclave. It reads the
alert log, the incident file and the ledger; it never touches a capture
interface and never writes back toward the monitored network. That is why the
egress guard is not installed here -- there is nothing for it to guard.
"""
