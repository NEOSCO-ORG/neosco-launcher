CREATE TABLE error_pages (
 scope TEXT NOT NULL,
 status INTEGER NOT NULL CHECK(status IN (403,404,429,502,503,504)),
 template TEXT NOT NULL,
 intercept INTEGER NOT NULL CHECK(intercept IN (0,1)),
 PRIMARY KEY(scope,status)
) STRICT;
