-- SPDX-License-Identifier: Apache-2.0
--
-- The stored run index (ADR-0103).
--
-- The runs table used to be derived on every read by parsing every event of
-- the ledger, so one page cost as much as the whole ledger. This keeps what
-- that derivation produced, per run, for the events up to a mark, and leaves
-- the events after the mark to be derived at read time as before.
--
--   innsegl.run_index        one row per run: the facts of its events up to
--                            the mark. Not hash-covered, not in any segment,
--                            not anchored. It is a cache of the chain and can
--                            be emptied and folded again at any time.
--
--   innsegl.run_index_mark   the chain position the rows above are folded
--                            through. One row. 0 means nothing is folded, and
--                            every read derives everything, as before.
--
--   innsegl.run_facts()      what every reader reads: the stored rows merged
--                            with the facts of the events after the mark. It
--                            is exact at every instant, whatever the mark.
--
--   innsegl.fold_run_index() moves the mark to the newest event. The one
--                            writer of the two tables.
--
-- `repos` holds the values as the chain carries them, a pseudonym included,
-- and never the literal an alias resolves to: an erased name must stay erased
-- here too (ADR-0080). A reader resolves them when it reads.
--
-- An append never touches any of this. A fold that fails or never runs makes
-- reads slower, not wrong.

CREATE TABLE innsegl.run_index (
    run_id           text PRIMARY KEY,
    -- The run's registration: its chain position and its members. NULL while
    -- the folded events hold none.
    chain_position   bigint,
    registered_at    timestamptz,
    spiffe_id        text,
    agent_type       text,
    task_ref         text,
    parent_run_id    text,
    last_event_at    timestamptz NOT NULL,
    commits          integer NOT NULL CHECK (commits >= 0),
    retired          boolean NOT NULL,
    withdrawn_at     timestamptz,
    last_activity_at timestamptz,
    repos            text[] NOT NULL
);

CREATE TABLE innsegl.run_index_mark (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    through   bigint NOT NULL DEFAULT 0 CHECK (through >= 0)
);
INSERT INTO innsegl.run_index_mark DEFAULT VALUES;

-- The facts of the events in (after, upto], per run. upto NULL is "to the
-- newest". The aggregate the derived index always was, over a range.
--
-- The activity rule below is internal/ledger's ActivitySQL, verbatim; a test
-- holds the two together.
CREATE FUNCTION innsegl.run_facts_between(after bigint, upto bigint)
    RETURNS TABLE (
        run_id text, chain_position bigint, registered_at timestamptz,
        spiffe_id text, agent_type text, task_ref text, parent_run_id text,
        last_event_at timestamptz, commits integer, retired boolean,
        withdrawn_at timestamptz, last_activity_at timestamptz, repos text[])
    LANGUAGE sql
    STABLE
    AS $$
        WITH scoped AS (
            SELECT e.chain_position, e.run_id, e.ts, e.event_type, e.source,
                   innsegl.event_body(e.canonical) AS body
              FROM innsegl.events e
             WHERE e.chain_position > run_facts_between.after
               AND (run_facts_between.upto IS NULL OR e.chain_position <= run_facts_between.upto)
               AND e.run_id IS NOT NULL
        )
        SELECT s.run_id,
               min(s.chain_position) FILTER (WHERE s.event_type = 'run_registered'),
               (array_agg(s.ts ORDER BY s.chain_position)
                    FILTER (WHERE s.event_type = 'run_registered'))[1],
               (array_agg(s.body ->> 'spiffe_id' ORDER BY s.chain_position)
                    FILTER (WHERE s.event_type = 'run_registered'))[1],
               (array_agg(s.body ->> 'agent_type' ORDER BY s.chain_position)
                    FILTER (WHERE s.event_type = 'run_registered'))[1],
               (array_agg(s.body ->> 'task_ref' ORDER BY s.chain_position)
                    FILTER (WHERE s.event_type = 'run_registered'))[1],
               (array_agg(s.body ->> 'parent_run_id' ORDER BY s.chain_position)
                    FILTER (WHERE s.event_type = 'run_registered'))[1],
               max(s.ts),
               count(*) FILTER (WHERE s.event_type = 'commit_recorded')::int,
               bool_or(s.event_type = 'run_retired'),
               max(s.ts) FILTER (WHERE s.event_type = 'run_expired'),
               max(s.ts) FILTER (WHERE (source IS DISTINCT FROM 'reaper' AND source IS DISTINCT FROM 'reconciler' AND source IS DISTINCT FROM 'system')),
               coalesce(array_agg(DISTINCT s.body ->> 'repo')
                        FILTER (WHERE s.body ->> 'repo' IS NOT NULL), '{}'::text[])
          FROM scoped s
         GROUP BY s.run_id
    $$;

-- The stored rows merged with the facts of (after, upto]. THE merge, written
-- once: a read merges the tail with it, and a fold stores what it returns.
-- `fresh` marks a run the range holds an event of.
--
-- The first registration stands. Instants take the newer, counts add, a
-- retirement on either side is a retirement, and repositories are the union.
CREATE FUNCTION innsegl.run_facts_merged(after bigint, upto bigint)
    RETURNS TABLE (
        run_id text, chain_position bigint, registered_at timestamptz,
        spiffe_id text, agent_type text, task_ref text, parent_run_id text,
        last_event_at timestamptz, commits integer, retired boolean,
        withdrawn_at timestamptz, last_activity_at timestamptz, repos text[],
        fresh boolean)
    LANGUAGE sql
    STABLE
    AS $$
        SELECT coalesce(s.run_id, t.run_id),
               coalesce(s.chain_position, t.chain_position),
               CASE WHEN s.chain_position IS NOT NULL THEN s.registered_at ELSE t.registered_at END,
               CASE WHEN s.chain_position IS NOT NULL THEN s.spiffe_id ELSE t.spiffe_id END,
               CASE WHEN s.chain_position IS NOT NULL THEN s.agent_type ELSE t.agent_type END,
               CASE WHEN s.chain_position IS NOT NULL THEN s.task_ref ELSE t.task_ref END,
               CASE WHEN s.chain_position IS NOT NULL THEN s.parent_run_id ELSE t.parent_run_id END,
               greatest(s.last_event_at, t.last_event_at),
               coalesce(s.commits, 0) + coalesce(t.commits, 0),
               coalesce(s.retired, false) OR coalesce(t.retired, false),
               greatest(s.withdrawn_at, t.withdrawn_at),
               greatest(s.last_activity_at, t.last_activity_at),
               CASE WHEN t.run_id IS NULL THEN s.repos
                    WHEN s.run_id IS NULL THEN t.repos
                    ELSE ARRAY(SELECT DISTINCT r FROM unnest(s.repos || t.repos) AS r ORDER BY r)
               END,
               t.run_id IS NOT NULL
          FROM innsegl.run_index s
          FULL JOIN innsegl.run_facts_between(run_facts_merged.after, run_facts_merged.upto) t
                 ON t.run_id = s.run_id
    $$;

-- What a reader reads: every run's facts as of now.
CREATE FUNCTION innsegl.run_facts()
    RETURNS TABLE (
        run_id text, chain_position bigint, registered_at timestamptz,
        spiffe_id text, agent_type text, task_ref text, parent_run_id text,
        last_event_at timestamptz, commits integer, retired boolean,
        withdrawn_at timestamptz, last_activity_at timestamptz, repos text[],
        fresh boolean)
    LANGUAGE sql
    STABLE
    AS $$
        SELECT * FROM innsegl.run_facts_merged(
            (SELECT through FROM innsegl.run_index_mark), NULL)
    $$;

-- Folds the events after the mark into innsegl.run_index and moves the mark.
-- Returns the mark, or NULL when another fold holds the lock.
--
-- SECURITY DEFINER, so the role that appends needs no UPDATE on anything: it
-- keeps the two rights it has. One fold at a time, by an advisory lock taken
-- without waiting.
--
-- Positions are strictly consecutive and an event's predecessor is committed
-- before it is inserted (migration 0001), so no event at or below the newest
-- visible position can appear later.
CREATE FUNCTION innsegl.fold_run_index() RETURNS bigint
    LANGUAGE plpgsql
    SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    was  bigint;
    upto bigint;
BEGIN
    IF NOT pg_try_advisory_xact_lock(hashtext('innsegl.run_index')) THEN
        RETURN NULL;
    END IF;
    SELECT through INTO was FROM innsegl.run_index_mark FOR UPDATE;
    SELECT coalesce(max(chain_position), 0) INTO upto FROM innsegl.events;
    IF upto <= was THEN
        RETURN was;
    END IF;

    INSERT INTO innsegl.run_index AS i (
        run_id, chain_position, registered_at, spiffe_id, agent_type, task_ref,
        parent_run_id, last_event_at, commits, retired, withdrawn_at,
        last_activity_at, repos)
    SELECT m.run_id, m.chain_position, m.registered_at, m.spiffe_id, m.agent_type,
           m.task_ref, m.parent_run_id, m.last_event_at, m.commits, m.retired,
           m.withdrawn_at, m.last_activity_at, m.repos
      FROM innsegl.run_facts_merged(was, upto) m
     WHERE m.fresh
    ON CONFLICT (run_id) DO UPDATE SET
        chain_position   = EXCLUDED.chain_position,
        registered_at    = EXCLUDED.registered_at,
        spiffe_id        = EXCLUDED.spiffe_id,
        agent_type       = EXCLUDED.agent_type,
        task_ref         = EXCLUDED.task_ref,
        parent_run_id    = EXCLUDED.parent_run_id,
        last_event_at    = EXCLUDED.last_event_at,
        commits          = EXCLUDED.commits,
        retired          = EXCLUDED.retired,
        withdrawn_at     = EXCLUDED.withdrawn_at,
        last_activity_at = EXCLUDED.last_activity_at,
        repos            = EXCLUDED.repos;

    UPDATE innsegl.run_index_mark SET through = upto;
    RETURN upto;
END;
$$;

REVOKE ALL ON FUNCTION innsegl.fold_run_index() FROM PUBLIC;
