"""Synthetic sshd-style log lines. Fixed seed => reproducible. IP addresses come
only from the documentation ranges (RFC 5737); users are invented."""
import random

USERS = ["alice", "bob", "carol", "dave", "erin", "test7", "svc_backup", "admin"]
NETS = ["192.0.2", "198.51.100", "203.0.113"]
TEMPLATES = [
    "Failed password for invalid user {u} from {ip} port {p} ssh2",
    "Accepted password for {u} from {ip} port {p} ssh2",
    "Connection closed by authenticating user {u} {ip} port {p} [preauth]",
    "pam_unix(sshd:auth): authentication failure; rhost={ip} user={u}",
]


def make_messages(n, seed=0, size=160):
    """n messages of exactly `size` characters (padded), seeded."""
    rng = random.Random(seed)
    out = []
    for i in range(n):
        ip = f"{rng.choice(NETS)}.{rng.randint(1, 254)}"
        body = rng.choice(TEMPLATES).format(u=rng.choice(USERS), ip=ip,
                                            p=rng.randint(1024, 65535))
        line = f"Nov 23 10:{i // 60 % 60:02d}:{i % 60:02d} logvm sshd[{rng.randint(1000, 9999)}]: {body}"
        out.append(line.ljust(size)[:size])
    return out
