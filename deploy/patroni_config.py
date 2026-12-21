"""Generate Patroni node configs for externally provisioned isolated hosts."""
import json

NODES = ("pg1", "pg2", "pg3")


def patroni(name):
    if name not in NODES:
        raise ValueError(name)
    return {
        "scope": "sentinel", "name": name,
        "etcd3": {"hosts": [f"{node}:2379" for node in NODES]},
        "restapi": {"listen": f"{name}:8008", "connect_address": f"{name}:8008"},
        "bootstrap": {"dcs": {
            "ttl": 30, "loop_wait": 10, "retry_timeout": 10,
            "synchronous_mode": True, "synchronous_mode_strict": True,
            "maximum_lag_on_failover": 0,
            "postgresql": {"use_pg_rewind": True, "parameters": {
                "wal_level": "replica", "wal_log_hints": "on",
                "max_wal_senders": 10, "hot_standby": "on",
            }},
        }},
        "postgresql": {
            "listen": f"{name}:5432", "connect_address": f"{name}:5432",
            "data_dir": "/var/lib/postgresql/data",
            "authentication": {"replication": {"username": "replicator"},
                               "superuser": {"username": "postgres"}},
            "pg_hba": ["local all all peer"] + [
                f"host replication replicator {host} scram-sha-256" for host in NODES
            ] + [f"host sentinel sentinel_runtime,sentinel_migrator {gateway} scram-sha-256"
                 for gateway in ("gateway", "gateway2")],
        },
    }


def simulate(voters, synchronous, positions, committed, *, fenced, former_primary="pg1"):
    """Conservative offline promotion drill, never issues a promotion."""
    alive = set(voters).intersection(NODES)
    if not fenced or former_primary not in NODES or len(alive) < 2 or committed < 0:
        return None
    candidates = alive.intersection(synchronous) - {former_primary}
    return min((n for n in candidates if positions.get(n, -1) >= committed),
               key=lambda n: (-positions[n], n), default=None)


if __name__ == "__main__":
    import sys
    print(json.dumps(patroni(sys.argv[1]), indent=2))
