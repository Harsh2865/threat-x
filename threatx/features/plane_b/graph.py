"""Host communication graph, as streaming features.

Per-flow and per-entity features describe one host in isolation. Some of the
things worth catching are properties of the *shape* of the traffic instead: a
host that suddenly talks to peers it has never talked to, a set of internal
hosts reaching the same external address, one host bridging two groups that
otherwise never meet. None of that is visible in a flow record.

Three constraints shape what is computed here rather than what a graph library
would offer.

It has to be streaming. Edges arrive one flow at a time and answers are needed
while the capture is still playing, so anything requiring a finished graph is
out. Betweenness centrality is the obvious casualty: it is the feature a
lateral-movement detector would most like, and computing it exactly is O(V*E)
over a graph that never stops changing. What stands in for it is a local bridging
score, which is cheap, incremental, and honest about being an approximation.

It has to be bounded. A monitored gateway sees hundreds of thousands of
addresses, and a graph that keeps every node and edge is a memory leak with a
plausible-sounding name. Nodes are held in an LRU and edges are per-node LRUs,
both with counters for what fell off.

It has to be cheap. This runs on every flow record.

Measured on data/demo_full.pcap, 281,461 flow records. Three of these features
carry the signal: out_degree separates a flood (1) from a browsing host (23)
from a horizontal scan (133); peer_reuse separates amplification (3,185
contacts per peer) and slow HTTP (1,653) from ordinary traffic (1.8); and
new_peer_frac separates a scan touching everything once (0.97) from a host
revisiting what it knows (0.56).

Four of them are identically zero on that capture, and it is worth being precise
about why rather than presenting eight features as though all eight work.
in_degree, degree_ratio and mutual_frac are attributed to the flow initiator,
and an initiator is almost never itself initiated to -- internal clients dial
out, servers receive, and the two sets barely overlap. clustering is zero
because it asks whether a host's peers talk to each other, which is a property
of internal lateral movement; this capture is client-to-server, where peers are
unrelated external addresses by construction. bridging then collapses to a
rescaled out_degree, because it is defined as (1 - clustering) weighted by
degree.

They are kept because the phenomena they measure are real and simply absent from
this capture, not because they were observed to work. On traffic containing
internal east-west movement clustering and mutual_frac would separate; nothing
here demonstrates that they do.

The trained booster agrees, and its numbers are the sharper version of the
above. The plane accounts for 3.86% of total gain, of which out_degree alone is
3.27% and new_peer_frac 0.40%; the remaining six contribute 0.19% between them.
clustering was split on zero times and mutual_frac scores 0.000% gain across 374
splits. So two features do the work and the rest are carried on the argument
that this capture is not the deployment.

One further limit, and it is structural rather than a tuning problem. That same
run evicted 132,917 nodes against a 50,000 capacity: a spoofed SYN flood invents
a fresh source address per packet, and every one of them becomes a node that
pushes a real host out. Any structure keyed on host identity has this property
under spoofing, and raising the cap does not fix it -- it just spends more memory
on addresses that never existed. So graph features degrade precisely during a
volumetric attack, which is when the flood rules are firing anyway. Read
node_evictions from stats() before trusting these features on a capture.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass

NS = 1_000_000_000


@dataclass(slots=True)
class GraphFeatures:
    entity: str
    out_degree: float
    in_degree: float
    degree_ratio: float
    new_peer_frac: float
    peer_reuse: float
    clustering: float
    bridging: float
    mutual_frac: float


class _Node:
    """One host's adjacency, bounded."""

    __slots__ = ("out_peers", "in_peers", "first_seen_ns", "flows", "new_peers", "capacity")

    def __init__(self, capacity: int, now_ns: int) -> None:
        self.capacity = capacity
        self.out_peers: OrderedDict[str, int] = OrderedDict()
        self.in_peers: OrderedDict[str, int] = OrderedDict()
        self.first_seen_ns = now_ns
        self.flows = 0
        self.new_peers = 0

    def add_out(self, peer: str) -> bool:
        """Returns True if this peer had not been seen before."""
        fresh = peer not in self.out_peers
        if fresh:
            if len(self.out_peers) >= self.capacity:
                self.out_peers.popitem(last=False)
            self.out_peers[peer] = 1
            self.new_peers += 1
        else:
            self.out_peers[peer] += 1
            self.out_peers.move_to_end(peer)
        return fresh

    def add_in(self, peer: str) -> None:
        if peer in self.in_peers:
            self.in_peers[peer] += 1
            self.in_peers.move_to_end(peer)
            return
        if len(self.in_peers) >= self.capacity:
            self.in_peers.popitem(last=False)
        self.in_peers[peer] = 1


class CommunicationGraph:
    """Who talks to whom, within a bounded working set."""

    def __init__(self, node_capacity: int = 50_000, peer_capacity: int = 256) -> None:
        self.node_capacity = node_capacity
        self.peer_capacity = peer_capacity
        self._nodes: OrderedDict[str, _Node] = OrderedDict()
        self.node_evictions = 0

    def _node(self, host: str, now_ns: int) -> _Node:
        node = self._nodes.get(host)
        if node is None:
            if len(self._nodes) >= self.node_capacity:
                self._nodes.popitem(last=False)
                self.node_evictions += 1
            node = _Node(self.peer_capacity, now_ns)
            self._nodes[host] = node
        else:
            self._nodes.move_to_end(host)
        return node

    def observe(self, src: str, dst: str, now_ns: int) -> GraphFeatures:
        """Record one flow and return the source's current graph position."""
        source = self._node(src, now_ns)
        target = self._node(dst, now_ns)
        fresh = source.add_out(dst)
        target.add_in(src)
        source.flows += 1
        return self._features(src, source, fresh)

    def _features(self, host: str, node: _Node, fresh: bool) -> GraphFeatures:
        out_degree = len(node.out_peers)
        in_degree = len(node.in_peers)
        contacts = sum(node.out_peers.values())
        # The expensive one, and measured at 0.000% gain with zero splits in
        # the trained booster -- the model never once branched on it. It is kept
        # because it measures east-west structure this capture does not contain,
        # but it is not paid for on rows where it cannot be non-zero: fewer than
        # three peers cannot form a triangle, and that is most rows here, where
        # floods and single-exchange flows dominate.
        clustering = self._clustering(node) if len(node.out_peers) >= 3 else 0.0

        return GraphFeatures(
            entity=host,
            out_degree=float(out_degree),
            in_degree=float(in_degree),
            # A scanner talks to many and is talked to by almost none. A server
            # is the reverse. Centred at 0 so neither direction is the default.
            degree_ratio=(out_degree - in_degree) / max(1, out_degree + in_degree),
            new_peer_frac=node.new_peers / max(1, node.flows),
            # Contacts per distinct peer. Beaconing repeats to few; scanning
            # touches many once.
            peer_reuse=contacts / max(1, out_degree),
            clustering=clustering,
            bridging=self._bridging(node, clustering),
            mutual_frac=self._mutual(node),
        )

    def _clustering(self, node: _Node) -> float:
        """How much this host's peers talk to each other.

        Real user traffic clusters -- the hosts a workstation reaches tend to be
        reached by its neighbours too. A scan does not: its targets have nothing
        to do with one another. Counted over the peers currently held, so it is
        a local coefficient rather than the graph-wide one.
        """
        # 64 peers is 2,016 pair comparisons on every flow record, which at
        # flow-record rates is the most expensive thing in the feature planes.
        # 16 costs 120 and the coefficient is a local estimate either way.
        peers = list(node.out_peers)[-16:]
        if len(peers) < 2:
            return 0.0
        present = [p for p in peers if p in self._nodes]
        if len(present) < 2:
            return 0.0
        linked = 0
        possible = 0
        for i, a in enumerate(present):
            node_a = self._nodes[a]
            for b in present[i + 1 :]:
                possible += 1
                if b in node_a.out_peers or b in node_a.in_peers:
                    linked += 1
        return linked / possible if possible else 0.0

    def _bridging(self, node: _Node, clustering: float) -> float:
        """Stand-in for betweenness, computed locally.

        A host whose peers do not know each other sits between otherwise
        unconnected groups, which is the shape lateral movement makes. True
        betweenness needs the whole graph and a shortest-path pass over it; this
        is the complement of the local clustering, weighted by how many peers
        there are, and it is an approximation rather than the real quantity.
        """
        out_degree = len(node.out_peers)
        if out_degree < 3:
            return 0.0
        spread = 1.0 - clustering
        # Saturating rather than linear: past a few dozen unrelated peers the
        # distinction between "many" and "very many" stops meaning anything.
        return spread * min(1.0, out_degree / 32.0)

    def _mutual(self, node: _Node) -> float:
        """Share of peers that talk back.

        A one-way vantage drives this to zero for reasons that have nothing to
        do with the host, so it is only meaningful on a bidirectional capture
        and is declared as such in the registry.
        """
        if not node.out_peers:
            return 0.0
        both = sum(1 for p in node.out_peers if p in node.in_peers)
        return both / len(node.out_peers)

    def __len__(self) -> int:
        return len(self._nodes)

    def stats(self) -> dict:
        return {
            "nodes": len(self._nodes),
            "node_evictions": self.node_evictions,
        }
