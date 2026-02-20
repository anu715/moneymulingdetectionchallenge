"""
Multi-hop money mule network detection using graph analysis.
Transactions form a directed graph: accounts = nodes, transfers = edges.
"""
import networkx as nx
import pandas as pd
from datetime import datetime
from typing import Optional, Any

# Risk score weights (as specified)
SCORE_CYCLE = 2
SCORE_HIGH_FAN_OUT = 2
SCORE_MULTI_HOP = 3
SCORE_RAPID_LAYERING = 3
SCORE_HIGH_VALUE = 1

# Default thresholds
FAN_OUT_THRESHOLD = 5
MULTI_HOP_DEPTH = 4
RAPID_LAYERING_MIN_ACCOUNTS = 3


def _parse_timestamp(ts) -> Optional[datetime]:
    """Parse timestamp string to datetime."""
    if pd.isna(ts) or ts == "":
        return None
    try:
        if isinstance(ts, datetime):
            return ts
        if isinstance(ts, (int, float)):
            return datetime.fromtimestamp(float(ts))
        return pd.to_datetime(ts).to_pydatetime()
    except Exception:
        return None


def _filter_dataframe(
    df: pd.DataFrame,
    min_amount: float = 0,
    max_amount: Optional[float] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
) -> pd.DataFrame:
    """Filter dataframe by amount and time range."""
    df = df.copy()
    if min_amount > 0:
        df = df[df["amount"] >= min_amount]
    if max_amount is not None and max_amount > 0:
        df = df[df["amount"] <= max_amount]
    if "timestamp" in df.columns and (date_from or date_to):
        df["_ts"] = df["timestamp"].apply(_parse_timestamp)
        df = df.dropna(subset=["_ts"])
        if date_from:
            from_dt = _parse_timestamp(date_from) or pd.to_datetime(date_from).to_pydatetime()
            df = df[df["_ts"] >= from_dt]
        if date_to:
            to_dt = _parse_timestamp(date_to) or pd.to_datetime(date_to).to_pydatetime()
            df = df[df["_ts"] <= to_dt]
        df = df.drop(columns=["_ts"])
    return df


def build_transaction_graph(df: pd.DataFrame) -> nx.DiGraph:
    """Build directed graph from transaction dataframe."""
    G = nx.DiGraph()
    required = ["sender_id", "receiver_id", "amount"]
    if not all(c in df.columns for c in required):
        raise ValueError(f"DataFrame must contain: {required}")

    for _, row in df.iterrows():
        sender = str(row["sender_id"])
        receiver = str(row["receiver_id"])
        amount = float(row["amount"])
        ts = row.get("timestamp", "")
        if G.has_edge(sender, receiver):
            data = G.edges[sender, receiver]
            if "amounts" not in data:
                data["amounts"] = [data["amount"]]
                data["timestamps"] = [data.get("timestamp", "")]
            data["amounts"].append(amount)
            data["timestamps"].append(ts)
            data["amount"] = sum(data["amounts"])
        else:
            G.add_edge(sender, receiver, amount=amount, timestamp=ts)
    return G


def rule1_high_fan_out(G: nx.DiGraph, threshold: int = 5) -> set:
    """Rule 1: One account sends money to many accounts (high fan-out)."""
    return {n for n in G.nodes() if G.out_degree(n) >= threshold}


def rule2_multi_hop_chains(G: nx.DiGraph, max_paths: int = 2000) -> set:
    """Rule 2: Multi-hop chain A → B → C → D (3+ hops)."""
    suspicious = set()
    path_count = 0
    for source in G.nodes():
        if path_count >= max_paths:
            break
        stack = [(source, [source])]
        while stack and path_count < max_paths:
            node, path = stack.pop()
            if len(path) >= MULTI_HOP_DEPTH + 1:
                continue
            for _, target in G.out_edges(node):
                if target not in path:
                    new_path = path + [target]
                    if len(new_path) >= 4:
                        suspicious.update(new_path)
                        path_count += 1
                    stack.append((target, new_path))
    return suspicious


def rule3_circular_transactions(G: nx.DiGraph, max_cycles: int = 500) -> set:
    """Rule 3: Detect cycles using NetworkX simple_cycles()."""
    suspicious = set()
    try:
        count = 0
        for cycle in nx.simple_cycles(G):
            if count >= max_cycles:
                break
            if 2 <= len(cycle) <= 8:
                suspicious.update(cycle)
                count += 1
    except Exception:
        pass
    return suspicious


def rule4_rapid_layering(
    G: nx.DiGraph,
    df: pd.DataFrame,
    window_hours: float = 1,
) -> set:
    """Rule 4: Money moves across 3+ accounts within time window."""
    suspicious = set()
    if "timestamp" not in df.columns:
        return suspicious

    edges_with_time = []
    for _, row in df.iterrows():
        ts = _parse_timestamp(row.get("timestamp"))
        if ts:
            edges_with_time.append((str(row["sender_id"]), str(row["receiver_id"]), ts))
    edges_with_time.sort(key=lambda x: x[2])
    window_sec = window_hours * 3600

    def dfs_rapid(node: str, path: list, last_ts: datetime, depth: int, visited: set):
        if depth >= RAPID_LAYERING_MIN_ACCOUNTS:
            suspicious.update(path)
            return
        for s, t, ts in edges_with_time:
            if s == node and t not in visited and (
                last_ts is None or (ts - last_ts).total_seconds() <= window_sec
            ):
                dfs_rapid(t, path + [t], ts, depth + 1, visited | {t})

    for s, t, ts in edges_with_time:
        dfs_rapid(t, [s, t], ts, 2, {s, t})
    return suspicious


def rule5_high_value_flows(G: nx.DiGraph, threshold: float) -> set:
    """Rule 5: Accounts involved in transactions above amount threshold."""
    suspicious = set()
    for u, v, d in G.edges(data=True):
        if float(d.get("amount", 0)) >= threshold:
            suspicious.add(u)
            suspicious.add(v)
    return suspicious


def compute_risk_scores(
    G: nx.DiGraph,
    df: pd.DataFrame,
    rapid_layering_hours: float = 1,
    high_value_threshold: Optional[float] = None,
    fan_out_threshold: int = 5,
) -> dict:
    """Score accounts by risk."""
    cycle_nodes = rule3_circular_transactions(G)
    fan_out_nodes = rule1_high_fan_out(G, fan_out_threshold)
    multi_hop_nodes = rule2_multi_hop_chains(G)
    rapid_nodes = rule4_rapid_layering(G, df, rapid_layering_hours)
    high_value_nodes = rule5_high_value_flows(G, high_value_threshold) if high_value_threshold and high_value_threshold > 0 else set()

    scores = {}
    for node in G.nodes():
        score = 0
        reasons = []
        if node in cycle_nodes:
            score += SCORE_CYCLE
            reasons.append("cycle")
        if node in fan_out_nodes:
            score += SCORE_HIGH_FAN_OUT
            reasons.append("high_fan_out")
        if node in multi_hop_nodes:
            score += SCORE_MULTI_HOP
            reasons.append("multi_hop")
        if node in rapid_nodes:
            score += SCORE_RAPID_LAYERING
            reasons.append("rapid_layering")
        if node in high_value_nodes:
            score += SCORE_HIGH_VALUE
            reasons.append("high_value")
        scores[node] = {"score": score, "reasons": reasons}
    return scores


def get_risk_level(score: int) -> str:
    """Map score to risk level."""
    if score >= 6:
        return "high"
    if score >= 3:
        return "medium"
    return "low"


def compute_time_stats(df: pd.DataFrame) -> dict:
    """Compute time-based statistics."""
    if "timestamp" not in df.columns:
        return {"available": False}
    timestamps = df["timestamp"].apply(_parse_timestamp).dropna()
    if timestamps.empty:
        return {"available": False}
    ts_min = timestamps.min()
    ts_max = timestamps.max()
    return {
        "available": True,
        "date_from": ts_min.isoformat() if hasattr(ts_min, "isoformat") else str(ts_min),
        "date_to": ts_max.isoformat() if hasattr(ts_max, "isoformat") else str(ts_max),
        "span_days": (ts_max - ts_min).days if hasattr(ts_max - ts_min, "days") else None,
    }


def compute_amount_stats(df: pd.DataFrame) -> dict:
    """Compute amount-based statistics."""
    amounts = df["amount"].astype(float)
    return {
        "total_volume": float(amounts.sum()),
        "avg_amount": float(amounts.mean()),
        "max_amount": float(amounts.max()),
        "min_amount": float(amounts.min()),
        "transaction_count": len(df),
    }


def analyze_graph(
    df: pd.DataFrame,
    min_amount: float = 0,
    max_amount: Optional[float] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    rapid_layering_hours: float = 1,
    high_value_threshold: Optional[float] = None,
    fan_out_threshold: int = 5,
) -> dict:
    """Orchestrate full analysis with configurable filters."""
    original_count = len(df)
    df = _filter_dataframe(df, min_amount, max_amount, date_from, date_to)
    filtered_count = original_count - len(df)

    G = build_transaction_graph(df)
    risk_scores = compute_risk_scores(
        G, df, rapid_layering_hours, high_value_threshold, fan_out_threshold
    )

    nodes = []
    for n in G.nodes():
        info = risk_scores.get(n, {"score": 0, "reasons": []})
        score = info["score"]
        nodes.append({
            "id": n,
            "risk_score": score,
            "risk_level": get_risk_level(score),
            "reasons": info["reasons"],
        })

    links = []
    for u, v, d in G.edges(data=True):
        links.append({
            "source": u,
            "target": v,
            "amount": float(d.get("amount", 0)),
        })

    risk_table = sorted(
        [{"account_id": n["id"], "risk_score": n["risk_score"], "risk_level": n["risk_level"], "reasons": n["reasons"]} for n in nodes],
        key=lambda x: x["risk_score"],
        reverse=True,
    )

    cycles = []
    try:
        for c in nx.simple_cycles(G):
            if 2 <= len(c) <= 8:
                cycles.append(list(c))
    except Exception:
        pass

    time_stats = compute_time_stats(df)
    amount_stats = compute_amount_stats(df)

    return {
        "nodes": nodes,
        "links": links,
        "risk_table": risk_table,
        "cycles": cycles,
        "stats": {
            "total_nodes": G.number_of_nodes(),
            "total_edges": G.number_of_edges(),
            "high_risk_count": sum(1 for n in nodes if n["risk_level"] == "high"),
            "medium_risk_count": sum(1 for n in nodes if n["risk_level"] == "medium"),
            "filtered_transactions": filtered_count,
        },
        "time_stats": time_stats,
        "amount_stats": amount_stats,
        "filters_applied": {
            "min_amount": min_amount,
            "max_amount": max_amount,
            "date_from": date_from,
            "date_to": date_to,
            "rapid_layering_hours": rapid_layering_hours,
            "high_value_threshold": high_value_threshold,
        },
    }
