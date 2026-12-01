DROP INDEX IF EXISTS dev_caloptreyx_reverseproxy_cleanup_pending_idx;

ALTER TABLE dev_caloptreyx_reverseproxy_cleanup
    DROP COLUMN next_attempt;
