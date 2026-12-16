import unittest

from stack_helpers import new_file_diff, run_diff

from packs.stacks import graphql


class GraphqlOperationTracing(unittest.TestCase):
    def test_operation_regex_finds_every_field_of_a_multiline_block(self):
        block = "extend type Query {\n  listOrders(first: Int): [Order!]!\n  getOrder(id: ID!): Order\n}"
        self.assertEqual(sorted(graphql.GQL_OP_RE.findall(block)), ["getOrder", "listOrders"])

    def test_consumer_is_traced_when_operation_is_not_the_first_added_line(self):
        diff = new_file_diff(
            "api/schema.graphqls",
            ["extend type Query {", "  listOrders(first: Int): [Order!]!", "}"],
        ) + new_file_diff(
            "web/src/lib/orders.ts",
            ["export const q = `query { listOrders(first: 10) { id } }`;"],
        )
        _, impact = run_diff(diff)
        symbols = [c["symbol"] for c in impact["cross_repo_consumers"]]
        self.assertIn("listOrders", symbols)

    def test_single_line_schema_still_traced(self):
        diff = new_file_diff("api/schema.graphqls", ["  listOrders(first: Int): [Order!]!"]) + new_file_diff(
            "web/src/lib/orders.ts", ["export const q = `query { listOrders(first: 10) { id } }`;"]
        )
        _, impact = run_diff(diff)
        self.assertIn("listOrders", [c["symbol"] for c in impact["cross_repo_consumers"]])


if __name__ == "__main__":
    unittest.main()
