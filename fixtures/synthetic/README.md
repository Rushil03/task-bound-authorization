# Synthetic enterprise fixture v1

`enterprise-v1.json` is authored application data for the simulator, not a production export. All names, addresses, accounts, bank references, messages, and file content are synthetic. No real credentials or external effects exist.

The fixture contains two records of each of eight resource kinds (CRM tickets/customers, HR employees/payroll, finance vendors/invoices, IAM identities, files), plus two historical outbox entries. One CRM ticket represents an IT access request. Every business field has an explicit classification. Relationship references must exist and agree with typed business data.

`load_fixture(Path(...))` rejects unknown fields, duplicate JSON keys, coercions, invalid references, duplicate IDs, incomplete kinds, and payloads exceeding the v1 wire limit. `Fixture.fixture_hash` binds schema, identity, description, metadata, content, and historical messages; resource and message ordering does not change it. Action execution never mutates this source file.

To create isolated local state, call `Database(absolute_path).initialize()` and `database.seed(run_id, fixture)`. Seed refuses an existing run, including one that has stopped. `database.snapshot_hash(run_id)` hashes canonical logical business state, not SQLite pages, timestamps, or file layout. These are trusted Python administration APIs. Authenticated HTTP seed/stop/reset/archive routes are documented in `docs/contracts/synthetic-tools.md`; agent processes must not hold fixture-admin credentials.
