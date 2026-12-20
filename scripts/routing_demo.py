"""Demonstration of local routing knowledge, not a real DHT lookup."""
from routing import Contact, RoutingTable, xor_distance


def node_id(number: int) -> bytes:
    return number.to_bytes(32, 'big')  # deterministic synthetic IDs for demo only


def main():
    table = RoutingTable(node_id(0), k=3)
    for number in (8, 9, 10, 11, 2, 4):
        c = Contact(node_id(number), '127.0.0.1', 5000 + number)
        result = table.observe(c)
        print(f'Contact {number:>2}: {result}')
    print('\nBuckets (oldest -> newest):')
    for index, contacts in table.bucket_contents().items():
        print(f'  bucket[{index}]: {[c.port for c in contacts]}')
    print('\nKnown contacts closest to target 3:')
    for c in table.nearest(node_id(3), limit=3):
        print(f'  port {c.port}, XOR distance = {xor_distance(c.node_id, node_id(3))}')
    print('\nAttention: this is a LOCAL routing table, not FIND_NODE over the network.')


if __name__ == '__main__':
    main()
