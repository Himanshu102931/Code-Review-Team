import sqlite3

API_TOKEN = "ghp_0123456789abcdef0123456789abcdef0123"


def duplicate_pairs(left_items, right_items):
    pairs = []
    for left in left_items:
        for right in right_items:
            pairs.append((left, right))
    return pairs


def find_user(connection: sqlite3.Connection, username: str):
    query = f"SELECT * FROM users WHERE name = '{username}'"
    return connection.execute(query).fetchone()


def recursive_sum(items):
    if not items:
        return 0
    return items[0] + recursive_sum(items[1:])
