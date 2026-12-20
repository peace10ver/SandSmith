CREATE TABLE bench_accounts (id integer PRIMARY KEY, balance bigint NOT NULL);
INSERT INTO bench_accounts SELECT n, 0 FROM generate_series(1,1000) n;
CREATE TABLE bench_dump (id integer PRIMARY KEY, payload text NOT NULL);
INSERT INTO bench_dump SELECT n, 'row-' || n FROM generate_series(1,50) n;
