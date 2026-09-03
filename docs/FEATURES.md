# Features

*Generated from `threatx.contracts.features`. Do not edit by hand.*

| Feature | Plane | Type | Unit | Valid capture modes | Min fidelity | Description |
|---|---|---|---|---|---|---|
| `ack_fwd` | A | int | count | all | flow_record | ACK count, fwd |
| `ack_rev` | A | int | count | all | flow_record | ACK count, rev |
| `both_directions` | A | bool | bool | all | flow_record | reverse direction was observed at all |
| `burstiness_fwd` | A | float | ratio | all | full_packet | (std-mean)/(std+mean) of gaps, fwd |
| `burstiness_rev` | A | float | ratio | all | full_packet | (std-mean)/(std+mean) of gaps, rev |
| `bytes_fwd` | A | int | bytes | all | flow_record | bytes in the fwd direction |
| `bytes_per_pkt_fwd` | A | float | bytes | all | flow_record | mean packet size, fwd |
| `bytes_per_pkt_rev` | A | float | bytes | all | flow_record | mean packet size, rev |
| `bytes_per_s` | A | float | bytes/s | all | flow_record | throughput over the window |
| `bytes_ratio_out_in` | A | float | ratio | bidirectional | flow_record | outbound to inbound byte ratio; unavailable without the reverse direction |
| `bytes_rev` | A | int | bytes | all | flow_record | bytes in the rev direction |
| `bytes_total` | A | int | bytes | all | flow_record | bytes in both directions |
| `dns_bigram_loglik` | C | float | log2 | all | full_packet | mean log2 bigram probability under a benign model |
| `dns_consonant_run_max` | C | int | chars | all | full_packet | longest consonant run |
| `dns_digit_ratio` | C | float | ratio | all | full_packet | digit fraction of the label |
| `dns_failure_frac` | C | float | ratio | bidirectional, ingress_only | full_packet | NXDOMAIN share; only observable when responses are captured |
| `dns_hex_ratio` | C | float | ratio | all | full_packet | hex-character fraction |
| `dns_is_tunnel_qtype` | C | bool | bool | all | full_packet | TXT, NULL, CNAME, MX or SPF |
| `dns_label_count` | C | int | count | all | full_packet | number of dot-separated labels |
| `dns_lz_ratio` | C | float | ratio | all | full_packet | compressed size over raw; random text compresses badly |
| `dns_max_label_len` | C | int | chars | all | full_packet | longest label; tunnels run near the 63-byte limit |
| `dns_max_subdomains_per_parent` | C | float | count | all | full_packet | most subdomains under one registered domain; the tunnelling signal |
| `dns_mean_subdomain_len_per_parent` | C | float | chars | all | full_packet | mean subdomain length |
| `dns_qname_entropy` | C | float | bits | all | full_packet | Shannon entropy of the controlled label |
| `dns_qname_len` | C | int | chars | all | full_packet | length of the queried name |
| `dns_qtype` | C | categorical | — | all | full_packet | query type |
| `dns_queries_per_min` | C | float | 1/min | all | full_packet | query rate for this client |
| `dns_repeat_query_frac` | C | float | ratio | all | full_packet | repeated lookups, which imply failures we cannot see directly |
| `dns_subdomain_len` | C | int | chars | all | full_packet | length of the attacker-controlled part |
| `dns_trigram_loglik` | C | float | log2 | all | full_packet | mean log2 trigram probability |
| `dns_tunnel_qtype_share` | C | float | ratio | all | full_packet | share of queries using tunnel-friendly types |
| `dns_unique_qnames_per_min` | C | float | 1/min | all | full_packet | distinct names per minute; the DGA signal |
| `dns_unique_registered_domains` | C | float | count | all | full_packet | distinct registered domains queried |
| `dns_vowel_ratio` | C | float | ratio | all | full_packet | vowel fraction; dictionary DGAs stay high |
| `duration_s` | A | float | s | all | flow_record | length of this flow window |
| `fin_fwd` | A | int | count | all | flow_record | FIN count, fwd |
| `fin_rev` | A | int | count | all | flow_record | FIN count, rev |
| `flow_age_s` | A | float | s | all | flow_record | how long the flow has been open across all windows |
| `graph_bridging` | B | float | ratio | all | flow_record | local stand-in for betweenness: peers that do not know each other |
| `graph_clustering` | B | float | ratio | all | flow_record | how much this host's peers talk to each other; user traffic clusters, scans do not |
| `graph_degree_ratio` | B | float | ratio | all | flow_record | outbound against inbound degree; a scanner talks to many and is talked to by none |
| `graph_in_degree` | B | float | count | all | flow_record | distinct hosts that contacted this source |
| `graph_mutual_frac` | B | float | ratio | bidirectional | flow_record | share of peers that talked back |
| `graph_new_peer_frac` | B | float | ratio | all | flow_record | share of this host's flows that reached a first-time peer |
| `graph_out_degree` | B | float | count | all | flow_record | distinct hosts this source contacted |
| `graph_peer_reuse` | B | float | ratio | all | flow_record | contacts per distinct peer; beaconing repeats, scanning does not |
| `handshake_completed` | A | bool | bool | bidirectional | flow_record | SYN seen in both directions |
| `iat_cv_fwd` | A | float | ratio | all | full_packet | inter-arrival coefficient of variation, fwd; low means periodic |
| `iat_cv_rev` | A | float | ratio | all | full_packet | inter-arrival coefficient of variation, rev; low means periodic |
| `iat_max_fwd` | A | float | s | all | full_packet | longest gap, fwd |
| `iat_max_rev` | A | float | s | all | full_packet | longest gap, rev |
| `iat_mean_fwd` | A | float | s | all | full_packet | mean inter-arrival time, fwd |
| `iat_mean_rev` | A | float | s | all | full_packet | mean inter-arrival time, rev |
| `iat_min_fwd` | A | float | s | all | full_packet | shortest gap, fwd |
| `iat_min_rev` | A | float | s | all | full_packet | shortest gap, rev |
| `iat_std_fwd` | A | float | s | all | full_packet | inter-arrival spread, fwd |
| `iat_std_rev` | A | float | s | all | full_packet | inter-arrival spread, rev |
| `init_win_fwd` | A | int | bytes | all | sampled_1_in_n | initial TCP window, fwd |
| `init_win_rev` | A | int | bytes | all | sampled_1_in_n | initial TCP window, rev |
| `is_final` | A | bool | bool | all | flow_record | flow ended rather than rolled |
| `len_max_fwd` | A | int | bytes | all | flow_record | largest packet, fwd |
| `len_max_rev` | A | int | bytes | all | flow_record | largest packet, rev |
| `len_min_fwd` | A | int | bytes | all | flow_record | smallest packet, fwd |
| `len_min_rev` | A | int | bytes | all | flow_record | smallest packet, rev |
| `len_std_fwd` | A | float | bytes | all | sampled_1_in_n | packet size spread, fwd |
| `len_std_rev` | A | float | bytes | all | sampled_1_in_n | packet size spread, rev |
| `mtu_pkt_frac_fwd` | A | float | ratio | all | sampled_1_in_n | fraction over 1400 B, fwd |
| `mtu_pkt_frac_rev` | A | float | ratio | all | sampled_1_in_n | fraction over 1400 B, rev |
| `packets` | A | int | count | all | flow_record | packets in both directions |
| `pkts_fwd` | A | int | count | all | flow_record | packets in the fwd direction |
| `pkts_per_s` | A | float | pkt/s | all | flow_record | packet rate over the window |
| `pkts_ratio_out_in` | A | float | ratio | bidirectional | flow_record | outbound to inbound packet ratio |
| `pkts_rev` | A | int | count | all | flow_record | packets in the rev direction |
| `psh_fwd` | A | int | count | all | flow_record | PSH count, fwd |
| `psh_rev` | A | int | count | all | flow_record | PSH count, rev |
| `quic_alpn_count` | C | int | count | all | full_packet | advertised application protocols |
| `quic_cipher_count` | C | int | count | all | full_packet | offered cipher suites after GREASE removal |
| `quic_ext_count` | C | int | count | all | full_packet | offered extensions |
| `quic_group_count` | C | int | count | all | full_packet | offered supported groups |
| `quic_has_grease` | C | bool | bool | all | full_packet | GREASE present; browsers do this, most malware does not |
| `quic_has_h3` | C | bool | bool | all | full_packet | HTTP/3 advertised; its absence on UDP/443 is odd |
| `quic_has_sni` | C | bool | bool | all | full_packet | server name offered |
| `quic_ja3_rarity` | C | float | ratio | all | full_packet | how rarely this QUIC fingerprint appears |
| `quic_sni_entropy` | C | float | bits | all | full_packet | entropy of the first SNI label |
| `quic_sni_is_ip` | C | bool | bool | all | full_packet | SNI is a literal address rather than a name |
| `quic_sni_len` | C | int | chars | all | full_packet | length of the offered server name |
| `rst_fwd` | A | int | count | all | flow_record | RST count, fwd |
| `rst_rev` | A | int | count | all | flow_record | RST count, rev |
| `small_pkt_frac_fwd` | A | float | ratio | all | sampled_1_in_n | fraction under 100 B, fwd |
| `small_pkt_frac_rev` | A | float | ratio | all | sampled_1_in_n | fraction under 100 B, rev |
| `splt_iat_00` | A | float | s | all | full_packet | gap before packet 0 |
| `splt_iat_01` | A | float | s | all | full_packet | gap before packet 1 |
| `splt_iat_02` | A | float | s | all | full_packet | gap before packet 2 |
| `splt_iat_03` | A | float | s | all | full_packet | gap before packet 3 |
| `splt_iat_04` | A | float | s | all | full_packet | gap before packet 4 |
| `splt_iat_05` | A | float | s | all | full_packet | gap before packet 5 |
| `splt_iat_06` | A | float | s | all | full_packet | gap before packet 6 |
| `splt_iat_07` | A | float | s | all | full_packet | gap before packet 7 |
| `splt_iat_08` | A | float | s | all | full_packet | gap before packet 8 |
| `splt_iat_09` | A | float | s | all | full_packet | gap before packet 9 |
| `splt_iat_10` | A | float | s | all | full_packet | gap before packet 10 |
| `splt_iat_11` | A | float | s | all | full_packet | gap before packet 11 |
| `splt_iat_12` | A | float | s | all | full_packet | gap before packet 12 |
| `splt_iat_13` | A | float | s | all | full_packet | gap before packet 13 |
| `splt_iat_14` | A | float | s | all | full_packet | gap before packet 14 |
| `splt_iat_15` | A | float | s | all | full_packet | gap before packet 15 |
| `splt_iat_16` | A | float | s | all | full_packet | gap before packet 16 |
| `splt_iat_17` | A | float | s | all | full_packet | gap before packet 17 |
| `splt_iat_18` | A | float | s | all | full_packet | gap before packet 18 |
| `splt_iat_19` | A | float | s | all | full_packet | gap before packet 19 |
| `splt_len_00` | A | int | bytes | all | full_packet | signed length of packet 0 in the flow; negative means reverse |
| `splt_len_01` | A | int | bytes | all | full_packet | signed length of packet 1 in the flow; negative means reverse |
| `splt_len_02` | A | int | bytes | all | full_packet | signed length of packet 2 in the flow; negative means reverse |
| `splt_len_03` | A | int | bytes | all | full_packet | signed length of packet 3 in the flow; negative means reverse |
| `splt_len_04` | A | int | bytes | all | full_packet | signed length of packet 4 in the flow; negative means reverse |
| `splt_len_05` | A | int | bytes | all | full_packet | signed length of packet 5 in the flow; negative means reverse |
| `splt_len_06` | A | int | bytes | all | full_packet | signed length of packet 6 in the flow; negative means reverse |
| `splt_len_07` | A | int | bytes | all | full_packet | signed length of packet 7 in the flow; negative means reverse |
| `splt_len_08` | A | int | bytes | all | full_packet | signed length of packet 8 in the flow; negative means reverse |
| `splt_len_09` | A | int | bytes | all | full_packet | signed length of packet 9 in the flow; negative means reverse |
| `splt_len_10` | A | int | bytes | all | full_packet | signed length of packet 10 in the flow; negative means reverse |
| `splt_len_11` | A | int | bytes | all | full_packet | signed length of packet 11 in the flow; negative means reverse |
| `splt_len_12` | A | int | bytes | all | full_packet | signed length of packet 12 in the flow; negative means reverse |
| `splt_len_13` | A | int | bytes | all | full_packet | signed length of packet 13 in the flow; negative means reverse |
| `splt_len_14` | A | int | bytes | all | full_packet | signed length of packet 14 in the flow; negative means reverse |
| `splt_len_15` | A | int | bytes | all | full_packet | signed length of packet 15 in the flow; negative means reverse |
| `splt_len_16` | A | int | bytes | all | full_packet | signed length of packet 16 in the flow; negative means reverse |
| `splt_len_17` | A | int | bytes | all | full_packet | signed length of packet 17 in the flow; negative means reverse |
| `splt_len_18` | A | int | bytes | all | full_packet | signed length of packet 18 in the flow; negative means reverse |
| `splt_len_19` | A | int | bytes | all | full_packet | signed length of packet 19 in the flow; negative means reverse |
| `src_bytes_in_60s` | B | float | bytes | all | flow_record | bytes received by this source in the last minute |
| `src_bytes_out_60s` | B | float | bytes | all | flow_record | bytes sent by this source in the last minute |
| `src_concurrent_long_flows` | B | float | count | all | flow_record | flows lasting over 30 s; the slow-HTTP signal |
| `src_distinct_dst_hosts_600s` | B | float | count | all | flow_record | distinct destinations over ten minutes |
| `src_distinct_dst_hosts_60s` | B | float | count | all | flow_record | distinct destinations in the last minute |
| `src_distinct_dst_ports_600s` | B | float | count | all | flow_record | distinct destination ports over ten minutes |
| `src_distinct_dst_ports_60s` | B | float | count | all | flow_record | distinct destination ports in the last minute |
| `src_egress_zscore` | B | float | sigma | all | flow_record | upload volume against this host's own baseline |
| `src_flows_per_s` | B | float | 1/s | all | flow_record | flow rate from this source |
| `src_one_packet_flow_frac` | B | float | ratio | all | flow_record | share of flows that never got a second packet |
| `src_out_in_ratio` | B | float | ratio | all | flow_record | outbound to inbound ratio for this source |
| `src_unanswered_flow_frac` | B | float | ratio | all | flow_record | share of flows that got no reply at all |
| `syn_fwd` | A | int | count | all | flow_record | SYN count, fwd |
| `syn_rev` | A | int | count | all | flow_record | SYN count, rev |
| `tls_alpn_count` | C | int | count | all | full_packet | advertised application protocols |
| `tls_cipher_count` | C | int | count | all | full_packet | offered cipher suites after GREASE removal |
| `tls_ext_count` | C | int | count | all | full_packet | offered extensions |
| `tls_group_count` | C | int | count | all | full_packet | offered supported groups |
| `tls_has_grease` | C | bool | bool | all | full_packet | GREASE present; browsers do this, most malware does not |
| `tls_has_h2` | C | bool | bool | all | full_packet | HTTP/2 advertised |
| `tls_has_sni` | C | bool | bool | all | full_packet | server name offered |
| `tls_ja3_rarity` | C | float | ratio | all | full_packet | how rarely this JA3 appears in observed traffic |
| `tls_session_ticket` | C | bool | bool | all | full_packet | session ticket extension present |
| `tls_sni_entropy` | C | float | bits | all | full_packet | entropy of the first SNI label |
| `tls_sni_is_ip` | C | bool | bool | all | full_packet | SNI is a literal address rather than a name |
| `tls_sni_len` | C | int | chars | all | full_packet | length of the offered server name |
| `tls_version` | C | categorical | — | all | full_packet | ClientHello version field |
| `ttl_mean_fwd` | A | float | hops | all | sampled_1_in_n | mean TTL, fwd |
| `ttl_mean_rev` | A | float | hops | all | sampled_1_in_n | mean TTL, rev |
| `ttl_std_fwd` | A | float | hops | all | sampled_1_in_n | TTL spread, fwd; stable for one real host, wide for spoofed sources |
| `ttl_std_rev` | A | float | hops | all | sampled_1_in_n | TTL spread, rev; stable for one real host, wide for spoofed sources |
| `window_index` | A | int | count | all | flow_record | which window of an ongoing flow this is |
