CREATE TABLE alerts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now(),
    scenario varchar NOT NULL,
    source_ip varchar,
    source_country varchar,
    source_as_name varchar,
    source_latitude real,
    source_longitude real,
    events_count integer DEFAULT 0,
    kind varchar
);

CREATE TABLE decisions (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    until timestamptz,
    scenario varchar NOT NULL,
    type varchar NOT NULL,
    scope varchar NOT NULL,
    value varchar NOT NULL,
    origin varchar NOT NULL
);

INSERT INTO alerts (created_at, scenario, source_ip, source_country, source_as_name, source_latitude, source_longitude, events_count, kind) VALUES
    (now() - interval '1 hour',  'crowdsecurity/ssh-bf',       '203.0.113.10', 'CN', 'EXAMPLE-ASN-1', 39.9, 116.4, 5, 'crowdsec'),
    (now() - interval '2 hour',  'crowdsecurity/http-probing', '198.51.100.20','US', 'EXAMPLE-ASN-2', 37.7, -122.4, 2, 'waf'),
    (now() - interval '3 hour',  'crowdsecurity/ssh-bf',       '203.0.113.11', 'CN', 'EXAMPLE-ASN-1', 39.9, 116.4, 1, 'crowdsec'),
    (now() - interval '25 hour', 'crowdsecurity/http-scan',    '192.0.2.5',    'RU', 'EXAMPLE-ASN-3', 55.7, 37.6, 1, 'capi');

INSERT INTO decisions (until, scenario, type, scope, value, origin) VALUES
    (now() + interval '2 hour', 'crowdsecurity/ssh-bf', 'ban', 'Ip', '203.0.113.10', 'crowdsec');

CREATE USER threatmap_reader WITH LOGIN PASSWORD 'test-only-password-12345678';
GRANT CONNECT ON DATABASE crowdsec_test TO threatmap_reader;
GRANT USAGE ON SCHEMA public TO threatmap_reader;
GRANT SELECT ON alerts, decisions TO threatmap_reader;
