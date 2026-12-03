-- 0001_init: core data model (implementation plan section 4.3).
--
-- PARTITIONING
--   issues, issue_changes: HASH on project_id, 16 partitions, no default partition.
--     Primary keys include project_id (the partition key). issue_changes references
--     issues through (project_id, issue_id) with ON DELETE CASCADE.
--   measures, audit_events: RANGE on a timestamp (recorded_at / occurred_at), monthly
--     partitions created by gatelo_ensure_monthly_partitions() (called here and by the
--     server on every start). The DEFAULT partition is overflow only; the server
--     warns when it holds rows.
--
-- SCOPE
--   rules, users, groups and jobs are instance-wide (no organization_id).
--   quality_gates, quality_profiles and webhooks belong to one organization.

CREATE TABLE organizations (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    key         text NOT NULL UNIQUE,
    name        text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE devops_instances (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    kind            text NOT NULL CHECK (kind IN ('github','azuredevops')),
    name            text NOT NULL,
    base_url        text NOT NULL,
    config          jsonb NOT NULL DEFAULT '{}',
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, name)
);

-- Keyed by the platform's immutable repository id, never by name.
CREATE TABLE repositories (
    id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id    bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    devops_instance_id bigint REFERENCES devops_instances(id) ON DELETE SET NULL,
    platform_id        text NOT NULL,          -- immutable id from the SCM platform
    name               text NOT NULL,          -- display name; may change
    scm_host           text NOT NULL CHECK (scm_host = lower(scm_host)),  -- where the code lives (e.g. github.com)
    ci_host            text CHECK (ci_host = lower(ci_host)),             -- where it is built (e.g. dev.azure.com); may differ
    default_branch     text NOT NULL DEFAULT 'main',
    created_at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, scm_host, platform_id)
);
CREATE INDEX repositories_devops_instance_idx ON repositories (devops_instance_id);

-- A repository may hold many projects (monorepo), each with a path scope.
CREATE TABLE projects (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repository_id bigint NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    key           text NOT NULL,
    name          text NOT NULL,
    path_scope    text NOT NULL DEFAULT '',   -- '' = whole repo; else relative subdirectory prefix
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (repository_id, key),
    UNIQUE (repository_id, path_scope),
    CONSTRAINT projects_path_scope_check CHECK (
        path_scope = ''
        OR (path_scope !~ '^/'
            AND path_scope !~ '/$'
            AND position(E'\\' in path_scope) = 0
            AND path_scope !~ '//'
            AND path_scope !~ '(^|/)\.\.(/|$)')
    )
);

CREATE TABLE branches (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id       bigint NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name             text NOT NULL,
    is_default       boolean NOT NULL DEFAULT false,
    last_analysis_at timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, name)
);
CREATE UNIQUE INDEX branches_one_default_idx ON branches (project_id) WHERE is_default;

CREATE TABLE pull_requests (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id  bigint NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    number      bigint NOT NULL,
    title       text NOT NULL DEFAULT '',
    source_branch text NOT NULL DEFAULT '',
    target_branch text NOT NULL DEFAULT '',
    state       text NOT NULL DEFAULT 'open',
    updated_at  timestamptz NOT NULL DEFAULT now(),
    purge_after timestamptz,
    UNIQUE (project_id, number)
);

CREATE TABLE quality_gates (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name            text NOT NULL,
    is_default      boolean NOT NULL DEFAULT false,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, name)
);
CREATE UNIQUE INDEX quality_gates_one_default_idx ON quality_gates (organization_id) WHERE is_default;

CREATE TABLE gate_conditions (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    gate_id     bigint NOT NULL REFERENCES quality_gates(id) ON DELETE CASCADE,
    metric      text NOT NULL,
    operator    text NOT NULL CHECK (operator IN ('GT','LT','EQ','NE')),
    threshold   text NOT NULL,
    on_new_code boolean NOT NULL DEFAULT true
);
CREATE INDEX gate_conditions_gate_idx ON gate_conditions (gate_id);

-- Instance-wide: rules are shared by every organization.
CREATE TABLE rules (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    key         text NOT NULL UNIQUE,
    engine      text NOT NULL,
    language    text NOT NULL DEFAULT '',
    name        text NOT NULL,
    description text NOT NULL DEFAULT '',
    type        text NOT NULL DEFAULT 'code_smell',
    severity    text NOT NULL DEFAULT 'major',
    standards   jsonb NOT NULL DEFAULT '{}',   -- CWE / OWASP mappings
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE quality_profiles (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name            text NOT NULL,
    language        text NOT NULL,
    parent_id       bigint REFERENCES quality_profiles(id) ON DELETE SET NULL,
    is_default      boolean NOT NULL DEFAULT false,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, name, language)
);
CREATE UNIQUE INDEX quality_profiles_one_default_idx ON quality_profiles (organization_id, language) WHERE is_default;
CREATE INDEX quality_profiles_parent_idx ON quality_profiles (parent_id);

CREATE TABLE profile_rules (
    profile_id bigint NOT NULL REFERENCES quality_profiles(id) ON DELETE CASCADE,
    rule_id    bigint NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
    severity   text,
    params     jsonb NOT NULL DEFAULT '{}',
    PRIMARY KEY (profile_id, rule_id)
);
CREATE INDEX profile_rules_rule_idx ON profile_rules (rule_id);

CREATE TABLE analyses (
    id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id        bigint NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    branch_id         bigint REFERENCES branches(id) ON DELETE CASCADE,
    pull_request_id   bigint REFERENCES pull_requests(id) ON DELETE CASCADE,
    head_sha          text NOT NULL,
    merge_sha         text,
    engines_lock_hash text NOT NULL,
    profile_hash      text NOT NULL,
    gate_id           bigint REFERENCES quality_gates(id) ON DELETE SET NULL,
    gate_status       text,
    scanner_version   text NOT NULL DEFAULT '',
    bundle_ref        text,
    analyzed_at       timestamptz NOT NULL DEFAULT now(),
    CHECK (branch_id IS NOT NULL OR pull_request_id IS NOT NULL)
);
CREATE INDEX analyses_project_idx ON analyses (project_id, analyzed_at DESC);
CREATE INDEX analyses_head_sha_idx ON analyses (head_sha);
CREATE INDEX analyses_branch_idx ON analyses (branch_id);
CREATE INDEX analyses_pull_request_idx ON analyses (pull_request_id);
CREATE INDEX analyses_gate_idx ON analyses (gate_id);

-- Hash-partitioned by project_id (see header). Issues are branch-scoped: one issue
-- per (project, branch, fingerprint). branch_id is NOT NULL so that uniqueness holds
-- (NULLs would be distinct). There are no PR-scoped issues in this schema.
CREATE TABLE issues (
    id            bigint GENERATED ALWAYS AS IDENTITY,
    created_at    timestamptz NOT NULL DEFAULT now(),
    project_id    bigint NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    branch_id     bigint NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
    rule_key      text NOT NULL,
    fingerprint   text NOT NULL,
    file_path     text NOT NULL DEFAULT '',
    line          integer,
    message       text NOT NULL DEFAULT '',
    severity      text NOT NULL DEFAULT 'major',
    type          text NOT NULL DEFAULT 'code_smell',
    status        text NOT NULL DEFAULT 'open',
    resolution    text,
    assignee_id   bigint,
    first_analysis_id bigint,
    last_analysis_id  bigint,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, id),
    UNIQUE (project_id, branch_id, fingerprint)
) PARTITION BY HASH (project_id);
CREATE INDEX issues_project_status_idx ON issues (project_id, status);
CREATE INDEX issues_branch_idx ON issues (branch_id);

-- Hash-partitioned by project_id (see header).
CREATE TABLE issue_changes (
    id         bigint GENERATED ALWAYS AS IDENTITY,
    created_at timestamptz NOT NULL DEFAULT now(),
    project_id bigint NOT NULL,
    issue_id   bigint NOT NULL,
    user_id    bigint,
    change     jsonb NOT NULL,
    PRIMARY KEY (project_id, id),
    FOREIGN KEY (project_id, issue_id) REFERENCES issues (project_id, id) ON DELETE CASCADE
) PARTITION BY HASH (project_id);
CREATE INDEX issue_changes_issue_idx ON issue_changes (project_id, issue_id);

DO $$
BEGIN
    FOR i IN 0..15 LOOP
        EXECUTE format('CREATE TABLE issues_p%s PARTITION OF issues FOR VALUES WITH (MODULUS 16, REMAINDER %s)', i, i);
        EXECUTE format('CREATE TABLE issue_changes_p%s PARTITION OF issue_changes FOR VALUES WITH (MODULUS 16, REMAINDER %s)', i, i);
    END LOOP;
END $$;

-- Creates monthly RANGE partitions (named <parent>_YYYY_MM, bounds in UTC) for the
-- current month through months_ahead months ahead. Idempotent; returns the number
-- created. A month whose range already holds rows in the DEFAULT partition cannot be
-- created: that raises a WARNING and the month is skipped (the server reports
-- default-partition rows on every start). Serialised by an advisory lock so
-- concurrent servers do not race.
CREATE FUNCTION gatelo_ensure_monthly_partitions(parent regclass, months_ahead integer DEFAULT 6)
RETURNS integer
LANGUAGE plpgsql AS $fn$
DECLARE
    rel_name   text;
    rel_schema text;
    base       timestamp;
    lo_ts      timestamp;
    hi_ts      timestamp;
    part_name  text;
    created    integer := 0;
BEGIN
    IF months_ahead IS NULL OR months_ahead < 0 THEN
        RAISE EXCEPTION 'months_ahead must be >= 0';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_partitioned_table WHERE partrelid = parent AND partstrat = 'r') THEN
        RAISE EXCEPTION '% is not a RANGE-partitioned table', parent;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('gatelo_ensure_monthly_partitions'));
    SELECT c.relname, n.nspname INTO rel_name, rel_schema
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.oid = parent;
    base := date_trunc('month', now() AT TIME ZONE 'UTC');
    FOR m IN 0..months_ahead LOOP
        lo_ts := base + make_interval(months => m);
        hi_ts := base + make_interval(months => m + 1);
        part_name := rel_name || '_' || to_char(lo_ts, 'YYYY_MM');
        IF to_regclass(format('%I.%I', rel_schema, part_name)) IS NOT NULL THEN
            CONTINUE;
        END IF;
        BEGIN
            EXECUTE format('CREATE TABLE %I.%I PARTITION OF %s FOR VALUES FROM (%L) TO (%L)',
                rel_schema, part_name, parent,
                to_char(lo_ts, 'YYYY-MM-DD') || ' 00:00:00+00',
                to_char(hi_ts, 'YYYY-MM-DD') || ' 00:00:00+00');
            created := created + 1;
        EXCEPTION WHEN check_violation THEN
            RAISE WARNING 'cannot create partition %: default partition of % holds rows in that range', part_name, parent;
        END;
    END LOOP;
    RETURN created;
END
$fn$;

-- Per analysis, per metric, with new-code variants. Partitioned by recorded_at.
CREATE TABLE measures (
    id          bigint GENERATED ALWAYS AS IDENTITY,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    project_id  bigint NOT NULL,
    analysis_id bigint NOT NULL,
    metric      text NOT NULL,
    value       double precision,
    new_code_value double precision,
    PRIMARY KEY (id, recorded_at)
) PARTITION BY RANGE (recorded_at);
-- DEFAULT is overflow only; monthly partitions come from gatelo_ensure_monthly_partitions.
CREATE TABLE measures_default PARTITION OF measures DEFAULT;
CREATE INDEX measures_project_metric_idx ON measures (project_id, metric, recorded_at DESC);
CREATE INDEX measures_analysis_idx ON measures (analysis_id);

-- Live per branch only; no history.
CREATE TABLE file_measures (
    branch_id  bigint NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
    file_path  text NOT NULL,
    metric     text NOT NULL,
    value      double precision,
    PRIMARY KEY (branch_id, file_path, metric)
);

CREATE TABLE components_sbom (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    analysis_id bigint NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    purl        text NOT NULL,
    name        text NOT NULL,
    version     text NOT NULL DEFAULT '',
    license     text,
    UNIQUE (analysis_id, purl)
);

CREATE TABLE vulnerabilities (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    component_id bigint NOT NULL REFERENCES components_sbom(id) ON DELETE CASCADE,
    advisory_id  text NOT NULL,
    severity     text NOT NULL DEFAULT 'unknown',
    fixed_in     text,
    summary      text NOT NULL DEFAULT '',
    UNIQUE (component_id, advisory_id)
);

CREATE TABLE portfolios (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name            text NOT NULL,
    UNIQUE (organization_id, name)
);

CREATE TABLE portfolio_members (
    portfolio_id bigint NOT NULL REFERENCES portfolios(id) ON DELETE CASCADE,
    project_id   bigint NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    PRIMARY KEY (portfolio_id, project_id)
);
CREATE INDEX portfolio_members_project_idx ON portfolio_members (project_id);

-- Instance-wide: users, groups (and rules, jobs) are not organization-scoped.
CREATE TABLE users (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    login         text NOT NULL,
    name          text NOT NULL DEFAULT '',
    email         text,
    external_id   text,
    active        boolean NOT NULL DEFAULT true,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_login_lower_idx ON users (lower(login));
CREATE UNIQUE INDEX users_email_lower_idx ON users (lower(email)) WHERE email IS NOT NULL;

CREATE TABLE groups (
    id   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL UNIQUE
);

CREATE TABLE group_members (
    group_id bigint NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id  bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX group_members_user_idx ON group_members (user_id);

CREATE TABLE permissions (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id      bigint REFERENCES users(id) ON DELETE CASCADE,
    group_id     bigint REFERENCES groups(id) ON DELETE CASCADE,
    project_id   bigint REFERENCES projects(id) ON DELETE CASCADE,  -- NULL = global
    permission   text NOT NULL,
    CHECK ((user_id IS NOT NULL) <> (group_id IS NOT NULL)),
    -- NULL project (global) must also be unique per subject and permission.
    UNIQUE NULLS NOT DISTINCT (user_id, group_id, project_id, permission)
);
CREATE INDEX permissions_group_idx ON permissions (group_id);
CREATE INDEX permissions_project_idx ON permissions (project_id);

-- Only a hash of the token is stored.
CREATE TABLE tokens (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id     bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name        text NOT NULL,
    token_hash  bytea NOT NULL UNIQUE,
    scope       text NOT NULL DEFAULT 'analysis',
    expires_at  timestamptz,
    last_used_at timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX tokens_user_idx ON tokens (user_id);

-- Partitioned by occurred_at (see header).
CREATE TABLE audit_events (
    id          bigint GENERATED ALWAYS AS IDENTITY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    actor_id    bigint,
    action      text NOT NULL,
    target_type text NOT NULL DEFAULT '',
    target_id   text NOT NULL DEFAULT '',
    details     jsonb NOT NULL DEFAULT '{}',
    PRIMARY KEY (id, occurred_at)
) PARTITION BY RANGE (occurred_at);
-- DEFAULT is overflow only; monthly partitions come from gatelo_ensure_monthly_partitions.
CREATE TABLE audit_events_default PARTITION OF audit_events DEFAULT;

CREATE TABLE webhooks (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id      bigint REFERENCES projects(id) ON DELETE CASCADE,
    url             text NOT NULL,
    -- HMAC signing needs the secret itself, so a hash is useless. The secret is stored
    -- encrypted with a server key; key management is designed in Phase 2a.
    secret_ciphertext bytea,
    events          text[] NOT NULL DEFAULT '{}',
    active          boolean NOT NULL DEFAULT true
);
CREATE INDEX webhooks_organization_idx ON webhooks (organization_id);
CREATE INDEX webhooks_project_idx ON webhooks (project_id);

CREATE TABLE jobs (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind         text NOT NULL,
    payload      jsonb NOT NULL DEFAULT '{}',
    status       text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','done','failed')),
    attempts     integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 5,
    run_at       timestamptz NOT NULL DEFAULT now(),
    locked_at    timestamptz,
    locked_by    text,
    last_error   text,
    lease_ms     bigint NOT NULL DEFAULT 0,  -- lease granted by the current claimant; locked_at is the last heartbeat
    created_at   timestamptz NOT NULL DEFAULT now(),
    finished_at  timestamptz
);
CREATE INDEX jobs_claim_idx ON jobs (run_at, id) WHERE status = 'queued';
-- Reclaim lookup: running jobs by last heartbeat (locked_at).
CREATE INDEX jobs_running_idx ON jobs (locked_at) WHERE status = 'running';

SELECT gatelo_ensure_monthly_partitions('measures', 6);
SELECT gatelo_ensure_monthly_partitions('audit_events', 6);
