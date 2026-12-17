-- NULL keeps historical hash-only observations distinct from a YARA-X miss.
BEGIN IMMEDIATE;
ALTER TABLE finding ADD COLUMN yara_json TEXT;
PRAGMA user_version = 3;
COMMIT;
