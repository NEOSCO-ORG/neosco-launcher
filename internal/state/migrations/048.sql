CREATE TABLE traffic_acknowledgments(
 environment TEXT NOT NULL,
 app TEXT NOT NULL,
 rule TEXT NOT NULL,
 path TEXT NOT NULL,
 actor TEXT NOT NULL,
 acknowledged_at INTEGER NOT NULL,
 note TEXT NOT NULL DEFAULT '',
 PRIMARY KEY(environment, app, rule, path)
) STRICT;
