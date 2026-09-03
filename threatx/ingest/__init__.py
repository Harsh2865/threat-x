"""Ingest sources: pcap replay, live replay with injection, diode listener.

No NetFlow/IPFIX/sFlow collector. The brief names exported flow records as an
input a monitoring enclave may be given, and the *fidelity* they imply is
implemented -- Fidelity.FLOW_RECORD, which detectors declare a minimum
against and stand down rather than run on input that cannot support them.
What is absent is the transport: nothing here opens a collector socket or
decodes a template. See docs/LIMITATIONS.md.
"""
