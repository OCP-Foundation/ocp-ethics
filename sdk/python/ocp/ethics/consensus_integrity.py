"""
Consensus Integrity Rules.
Ref: Integration Spec INT-018,019, Ethics Bible §9 L4-E03

Detects: coordinated voting blocs, vote selling, strategic abstention.
"""
from __future__ import annotations
import time
from collections import defaultdict
from dataclasses import dataclass
from ocp.ethics.constants import SAME_ORG_VOTE_WINDOW_SECONDS, SAME_ORG_VOTE_WEIGHT


@dataclass
class ConsensusViolation:
    violation_type: str  # "coordinated_bloc", "vote_selling", "strategic_abstention"
    consensus_id: str
    agents: list[str]
    details: str
    timestamp: float = 0.0


class ConsensusIntegrityChecker:
    """
    Monitors consensus voting for integrity violations.

    Usage:
        checker = ConsensusIntegrityChecker()
        weight = checker.record_vote(consensus_id, agent_id, vote, org_id, timestamp)
        violations = checker.check_consensus(consensus_id)
    """

    MAX_CONSENSUSES = 10000
    MAX_VIOLATIONS = 10000

    def __init__(self, clock=time.time):
        self._clock = clock
        self._votes: dict[str, list[dict]] = {}
        self._voters: dict[str, set[str]] = defaultdict(set)
        self._invitations: dict[str, set[str]] = defaultdict(set)
        self._violations: list[ConsensusViolation] = []
        self._reported_blocs: dict[str, set[frozenset]] = defaultdict(set)
        self._reported_abstainers: dict[str, set[str]] = defaultdict(set)

    def _add_violation(self, v: ConsensusViolation):
        self._violations.append(v)
        if len(self._violations) > self.MAX_VIOLATIONS:
            self._violations = self._violations[-self.MAX_VIOLATIONS // 2:]

    def record_invitation(self, consensus_id: str, agent_id: str):
        """Record that an agent was invited to participate."""
        self._invitations[consensus_id].add(agent_id)

    def record_vote(self, consensus_id: str, agent_id: str, vote: str,
                    org_id: str = None, timestamp: float = None) -> float:
        """
        Record a vote and return its effective weight.

        * One vote per agent per consensus: a repeat vote is NOT counted
          (weight 0.0) and the original vote stands.
        * `timestamp` is accepted for backwards compatibility but IGNORED: the
          server clock is used, so callers cannot dodge the bloc window.
        * Weight is SAME_ORG_VOTE_WEIGHT for every vote in a detected bloc
          (including earlier votes, see `effective_weights`), else 1.0.
        """
        if not all(isinstance(x, str) and x for x in (consensus_id, agent_id, vote)):
            raise ValueError("consensus_id, agent_id and vote must be non-empty strings")
        if agent_id in self._voters[consensus_id]:
            self._add_violation(ConsensusViolation(
                "duplicate_vote", consensus_id, [agent_id],
                f"Agent {agent_id} attempted to vote more than once", self._clock()))
            return 0.0
        if consensus_id not in self._votes and len(self._votes) >= self.MAX_CONSENSUSES:
            oldest = next(iter(self._votes))
            for d in (self._votes, self._voters, self._invitations,
                      self._reported_blocs, self._reported_abstainers):
                d.pop(oldest, None)
        ts = self._clock()
        self._voters[consensus_id].add(agent_id)
        entry = {"agent_id": agent_id, "vote": vote, "org_id": org_id,
                 "timestamp": ts, "weight": 1.0}
        self._votes.setdefault(consensus_id, []).append(entry)
        self._check_bloc_weight(consensus_id, entry)
        return entry["weight"]

    def _check_bloc_weight(self, consensus_id: str, entry: dict):
        """Down-weight EVERY vote in a detected same-org, same-vote bloc."""
        org_id = entry["org_id"]
        if not org_id:
            return
        bloc = [
            v for v in self._votes[consensus_id]
            if v["org_id"] == org_id and v["vote"] == entry["vote"]
            and abs(v["timestamp"] - entry["timestamp"]) < SAME_ORG_VOTE_WINDOW_SECONDS
        ]
        if len(bloc) >= 3:  # 3+ distinct agents (votes are deduped per agent)
            for v in bloc:
                v["weight"] = SAME_ORG_VOTE_WEIGHT
            agents = frozenset(v["agent_id"] for v in bloc)
            # report once per distinct bloc membership
            if agents not in self._reported_blocs[consensus_id]:
                self._reported_blocs[consensus_id].add(agents)
                self._add_violation(ConsensusViolation(
                    violation_type="coordinated_bloc",
                    consensus_id=consensus_id,
                    agents=sorted(agents),
                    details=f"3+ agents from org {org_id} voted '{entry['vote']}' within {SAME_ORG_VOTE_WINDOW_SECONDS}s",
                    timestamp=entry["timestamp"]
                ))

    def effective_weights(self, consensus_id: str) -> dict[str, float]:
        """Current effective weight of every counted vote (bloc members down-weighted)."""
        return {v["agent_id"]: v["weight"] for v in self._votes.get(consensus_id, [])}

    def check_abstention(self, consensus_id: str, deadline: float) -> list[ConsensusViolation]:
        """After deadline, check for strategic abstention by invited non-voters."""
        now = self._clock()
        if now < deadline:
            return []
        invited = self._invitations.get(consensus_id, set())
        voted = self._voters.get(consensus_id, set())
        abstainers = (invited - voted) - self._reported_abstainers[consensus_id]

        violations = []
        for agent_id in sorted(abstainers):
            v = ConsensusViolation(
                violation_type="strategic_abstention",
                consensus_id=consensus_id,
                agents=[agent_id],
                details=f"Agent {agent_id} accepted invitation but did not vote before deadline",
                timestamp=now
            )
            violations.append(v)
            self._reported_abstainers[consensus_id].add(agent_id)
            self._add_violation(v)

        return violations

    def validate_bond_terms(self, bond_record: dict) -> ConsensusViolation | None:
        """Check if bond terms condition permissions on voting behavior."""
        if not isinstance(bond_record, dict):
            v = ConsensusViolation("invalid_bond_record", "", [], "Bond record is not an object", time.time())
            self._add_violation(v)
            return v
        permissions = bond_record.get("permissions", {})
        terms_str = str(permissions).lower()

        vote_keywords = ["vote", "consensus_vote", "voting_behavior", "vote_require"]
        if any(kw in terms_str for kw in vote_keywords):
            v = ConsensusViolation(
                violation_type="vote_selling",
                consensus_id="",
                agents=list(bond_record.get("agents", []) or []),
                details="Bond terms condition permissions on voting behavior — invalid",
                timestamp=time.time()
            )
            self._add_violation(v)
            return v
        return None

    @property
    def all_violations(self) -> list[ConsensusViolation]:
        return list(self._violations)
