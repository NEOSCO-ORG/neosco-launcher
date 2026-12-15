ALTER TABLE sources ADD COLUMN repository TEXT NOT NULL DEFAULT '';
ALTER TABLE sources ADD COLUMN preferred INTEGER NOT NULL DEFAULT 0 CHECK(preferred IN (0,1));
UPDATE sources SET preferred=1 WHERE (environment,name) IN (SELECT environment,min(name) FROM sources GROUP BY environment);
CREATE UNIQUE INDEX one_preferred_source ON sources(environment) WHERE preferred=1;
