####################################################
# LSrouter.py
# Name:
# HUID:
#####################################################

import json
import heapq
from itertools import count

from router import Router
from packet import Packet


class LSrouter(Router):
    """Link state routing protocol implementation."""

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)  # DO NOT REMOVE

        self.heartbeat_time = heartbeat_time
        self.prev_tick = 0

        # Sequence number for this router's LSA
        self.seq_num = 0

        # Local neighbors: port -> {"endpoint": endpoint, "cost": cost}
        self.adj_links = {}

        # Link State Database:
        # router_addr -> {
        #     "sequence_number": sequence_number,
        #     "links": {neighbor_addr: cost}
        # }
        self.lsdb = {
            self.addr: {
                "sequence_number": 0,
                "links": {}
            }
        }

        # Destination -> outgoing port
        self.route_map = {}

    def handle_packet(self, port, packet):
        """Process incoming packets."""

        # Handle traceroute packets
        if packet.is_traceroute:
            if packet.dst_addr == self.addr:
                return

            if packet.dst_addr in self.route_map:
                egress_port = self.route_map[packet.dst_addr]
                self.send(egress_port, packet)

        # Handle routing packets (LSA)
        elif packet.is_routing:
            if port not in self.adj_links:
                return

            try:
                lsa_payload = json.loads(packet.content)
            except (TypeError, ValueError):
                return

            if not isinstance(lsa_payload, dict):
                return

            src_router = lsa_payload.get("origin")
            pkt_seq = lsa_payload.get("sequence_number")
            adj_map = lsa_payload.get("links")

            if src_router is None or pkt_seq is None:
                return

            if not isinstance(adj_map, dict):
                return

            if src_router == self.addr:
                return

            try:
                pkt_seq = int(pkt_seq)
            except (TypeError, ValueError):
                return

            if pkt_seq < 0:
                return

            # Validate link information
            parsed_links = {}

            for peer_addr, edge_weight in adj_map.items():
                try:
                    edge_weight = float(edge_weight)
                except (TypeError, ValueError):
                    continue

                if edge_weight >= 0:
                    parsed_links[peer_addr] = edge_weight

            # Check whether this LSA is newer
            cached_record = self.lsdb.get(src_router)

            if cached_record is not None:
                if pkt_seq <= cached_record["sequence_number"]:
                    return

            # Update Link State Database
            self.lsdb[src_router] = {
                "sequence_number": pkt_seq,
                "links": parsed_links
            }

            # Recalculate shortest paths
            self._recompute_routes()

            # Flood LSA to other neighbors
            self._flood_lsa(
                src_router,
                pkt_seq,
                parsed_links,
                skip_port=port
            )

    def handle_new_link(self, port, endpoint, cost):
        """Handle a newly added link."""

        self.adj_links[port] = {
            "endpoint": endpoint,
            "cost": cost
        }

        # Generate and broadcast a new LSA
        self._emit_local_lsa()

    def handle_remove_link(self, port):
        """Handle a removed link."""

        if port in self.adj_links:
            del self.adj_links[port]

        # Generate and broadcast an updated LSA
        self._emit_local_lsa()

    def handle_time(self, time_ms):
        """Handle periodic updates."""

        if time_ms - self.prev_tick >= self.heartbeat_time:
            self.prev_tick = time_ms

            # Broadcast a new LSA periodically
            self._emit_local_lsa()

    def _emit_local_lsa(self):
        """Create and broadcast this router's Link State Advertisement."""

        self.seq_num += 1

        local_edges = {}

        for link_info in self.adj_links.values():
            local_edges[link_info["endpoint"]] = link_info["cost"]

        # Update our own entry in the database
        self.lsdb[self.addr] = {
            "sequence_number": self.seq_num,
            "links": local_edges
        }

        # Recalculate routes
        self._recompute_routes()

        # Flood the new LSA
        self._flood_lsa(
            self.addr,
            self.seq_num,
            local_edges
        )

    def _flood_lsa(
        self,
        src_router,
        pkt_seq,
        parsed_links,
        skip_port=None
    ):
        """Send an LSA to all neighbors except the incoming port."""

        lsa_payload = {
            "origin": src_router,
            "sequence_number": pkt_seq,
            "links": parsed_links
        }

        raw_body = json.dumps(lsa_payload)

        for link_port, link_info in self.adj_links.items():
            if link_port == skip_port:
                continue

            lsa_pkt = Packet(
                Packet.ROUTING,
                self.addr,
                link_info["endpoint"],
                raw_body
            )

            self.send(link_port, lsa_pkt)

    def _recompute_routes(self):
        """Calculate shortest paths using Dijkstra's algorithm."""

        # Build graph from Link State Database
        topology = {}

        for node_addr, record in self.lsdb.items():
            topology[node_addr] = dict(record["links"])

        # Initialize Dijkstra
        min_dists = {
            self.addr: 0
        }

        initial_hops = {}
        settled = set()

        # Counter avoids comparing router addresses in heap ties
        seq_counter = count()

        min_heap = [
            (0, next(seq_counter), self.addr, None)
        ]

        while min_heap:
            accum_cost, _, curr_node, initial_hop = (
                heapq.heappop(min_heap)
            )

            if curr_node in settled:
                continue

            settled.add(curr_node)

            if curr_node != self.addr:
                initial_hops[curr_node] = initial_hop

            # Examine neighboring routers
            for adj_node, edge_weight in topology.get(
                curr_node, {}
            ).items():

                if adj_node in settled:
                    continue

                cand_cost = accum_cost + edge_weight

                if cand_cost < min_dists.get(adj_node, float("inf")):

                    min_dists[adj_node] = cand_cost

                    if curr_node == self.addr:
                        next_initial_hop = adj_node
                    else:
                        next_initial_hop = initial_hop

                    heapq.heappush(
                        min_heap,
                        (
                            cand_cost,
                            next(seq_counter),
                            adj_node,
                            next_initial_hop
                        )
                    )

        # Map neighbor addresses to local output ports
        peer_to_port = {}

        for link_port, link_info in self.adj_links.items():
            peer_to_port[link_info["endpoint"]] = link_port

        # Build new forwarding table
        updated_map = {}

        for target_node, initial_hop in initial_hops.items():
            if initial_hop in peer_to_port:
                updated_map[target_node] = (
                    peer_to_port[initial_hop]
                )

        self.route_map = updated_map

    def __repr__(self):
        """Return a string representation of the router."""

        return (
            f"LSrouter(addr={self.addr}, "
            f"neighbors={self.adj_links}, "
            f"forwarding_table={self.route_map})"
        )