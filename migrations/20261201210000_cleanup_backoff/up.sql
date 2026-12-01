ALTER TABLE dev_caloptreyx_reverseproxy_cleanup
    ADD COLUMN next_attempt TIMESTAMPTZ NOT NULL DEFAULT NOW();

CREATE INDEX dev_caloptreyx_reverseproxy_cleanup_pending_idx
    ON dev_caloptreyx_reverseproxy_cleanup (next_attempt);
