"""What an app's owner has put on the schemas that Supabase itself maintains, carried and proved with the rest.

A Supabase-format dump is the CLI's: it leaves the definitions of `auth` and `storage` out, because Auth and Storage make
those themselves. What a project adds to them goes with them: the policies on storage.objects that say who may read which
file, and the trigger on auth.users that makes the profile of a new user. Up to 0.25 a plane's backup had neither, its
drill said "schema identical", and after a restore or an import every private file was refused and new users got no
profile. Supabase's own guide says so too: "The restore doesn't report them as missing". The same is true for event
triggers, for the settings of the roles every request runs as, and for those of the database.

One query describes all of them as the statements that make them again. The dump writes these statements, the restore runs
them last, and the fingerprint hashes the same text on both sides, so a copy that lacks one of them is not "identical".
Each statement stands alone: one that cannot be run is named and does not take the restored data with it."""
from __future__ import annotations

# The roles every request runs as. Their settings are the project's to change; which libraries a session loads is the
# engine's image's.
REQUEST_ROLES = ("anon", "authenticated", "authenticator", "postgres", "service_role")
NOT_CARRIED_SETTINGS = "_preload_libraries$"
AUTH_OWN_FUNCTIONS = ("uid", "role", "email", "jwt")          # Auth's, whoever owns them on an old project
MARK = "paas-own"
SECTION = "additions"
NOT_IN_BACKUP = ("made before 0.26, so what the project added to the schemas auth and storage is not in it: policies on Storage files, "
                 "triggers on Auth's tables, event triggers, settings of the API's roles. Make them again from the project's migrations")


def _lit(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def _in(items) -> str:
    return "(" + ", ".join(_lit(x) for x in items) + ")"


def schemas(storage: bool) -> tuple[str, ...]:
    return ("auth", "storage") if storage else ("auth",)


def functions_sql() -> str:
    """Functions of the project's in the `auth` schema (auth.tenant_id(): old projects have them; Supabase allows no new
    ones). They come before the schema, whose policies call them."""
    return f"""SELECT 1 AS n, pg_get_functiondef(p.oid) || ';' || format(' ALTER FUNCTION %s OWNER TO %I;', p.oid::regprocedure, pg_get_userbyid(p.proowner))
      || CASE WHEN p.proacl IS NULL THEN '' ELSE format(' REVOKE ALL ON FUNCTION %s FROM PUBLIC;', p.oid::regprocedure) || coalesce((SELECT
         string_agg(format(' GRANT EXECUTE ON FUNCTION %s TO %s;', p.oid::regprocedure, CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE
         quote_ident(pg_get_userbyid(a.grantee)) END), '' ORDER BY a.grantee::regrole::text) FROM aclexplode(p.proacl) a), '') END AS x
      FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'auth' AND p.prokind IN ('f', 'p')
        AND pg_get_userbyid(p.proowner) !~ '^supabase_' AND p.proname NOT IN {_in(AUTH_OWN_FUNCTIONS)}"""


def _setting(target: str) -> str:
    """ALTER ... SET of one `name=value` as PostgreSQL keeps it. A list of names is kept quoted, any other value is not."""
    name, value = "split_part(c, '=', 1)", "substr(c, strpos(c, '=') + 1)"
    return (f"format('ALTER {target} SET %I TO %s;', {name}, CASE WHEN {name} IN ('search_path', 'temp_tablespaces') "
            f"THEN coalesce(nullif({value}, ''), '''''') ELSE quote_literal({value}) END)")


def items_sql(storage: bool) -> str:
    """Everything else, one statement (or two that belong together) a row, in the order in which it is made."""
    where = f"n.nspname IN {_in(schemas(storage))}"
    who = "CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(a.grantee)) END"
    acl = """a.grantee <> a.grantor AND (pg_get_userbyid(a.grantor) !~ '^supabase_' OR (a.grantee <> 0 AND
      pg_get_userbyid(a.grantee) !~ '^(anon|authenticated|authenticator|dashboard_user|postgres|service_role|supabase_.*|pg_.*)$'))"""

    def grant(on: str, what: str = "%s") -> str:
        return (f"CASE WHEN pg_get_userbyid(a.grantor) ~ '^supabase_' THEN '' ELSE format('SET ROLE %I; ', pg_get_userbyid(a.grantor)) END || "
                f"format('GRANT {what} ON {on} TO %s%s; RESET ROLE;'")
    return " UNION ALL ".join((
        # who may see and change which row: on storage.objects that is who may read which file
        f"""SELECT 1 AS n, format('CREATE POLICY %I ON %s AS %s FOR %s TO %s%s%s;', p.polname, p.polrelid::regclass,
          CASE WHEN p.polpermissive THEN 'PERMISSIVE' ELSE 'RESTRICTIVE' END,
          CASE p.polcmd WHEN 'r' THEN 'SELECT' WHEN 'a' THEN 'INSERT' WHEN 'w' THEN 'UPDATE' WHEN 'd' THEN 'DELETE' ELSE 'ALL' END,
          CASE WHEN 0 = ANY (p.polroles) THEN 'PUBLIC' ELSE (SELECT string_agg(quote_ident(rolname), ', ' ORDER BY rolname) FROM pg_roles
            WHERE oid = ANY (p.polroles)) END, coalesce(' USING (' || pg_get_expr(p.polqual, p.polrelid) || ')', ''),
          coalesce(' WITH CHECK (' || pg_get_expr(p.polwithcheck, p.polrelid) || ')', '')) AS x
          FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE {where}""",
        # a trigger is the project's when its function is: Auth's and Storage's own call a function of their own schema
        f"""SELECT 2, pg_get_triggerdef(t.oid) || ';' || CASE t.tgenabled WHEN 'O' THEN '' ELSE format(' ALTER TABLE %s %s TRIGGER %I;', t.tgrelid::regclass,
          CASE t.tgenabled WHEN 'D' THEN 'DISABLE' WHEN 'R' THEN 'ENABLE REPLICA' ELSE 'ENABLE ALWAYS' END, t.tgname) END
          FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_proc f ON f.oid = t.tgfoid
          WHERE NOT t.tgisinternal AND {where} AND f.pronamespace::regnamespace::text NOT IN ('auth', 'storage')""",
        f"""SELECT 3, {grant("SCHEMA %I")}, a.privilege_type, n.nspname, {who}, CASE WHEN a.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END)
          FROM pg_namespace n, aclexplode(n.nspacl) a WHERE {where} AND {acl}""",
        f"""SELECT 4, {grant("TABLE %s")}, a.privilege_type, c.oid::regclass, {who}, CASE WHEN a.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END)
          FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace, aclexplode(c.relacl) a WHERE c.relkind IN ('r', 'p', 'v') AND {where} AND {acl}""",
        f"""SELECT 5, {grant("TABLE %s", "%s (%I)")}, a.privilege_type, t.attname, c.oid::regclass, {who}, CASE WHEN a.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END)
          FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace, aclexplode(t.attacl) a
          WHERE t.attnum > 0 AND NOT t.attisdropped AND c.relkind IN ('r', 'p', 'v') AND {where} AND {acl}""",
        # settings: how long a visitor's query may run, which schemas the Data API shows, app.settings.*
        f"""SELECT 6, replace({_setting("ROLE paas_role")}, 'ALTER ROLE paas_role', format('ALTER ROLE %I', s.setrole::regrole::text))
          FROM pg_db_role_setting s, unnest(s.setconfig) c WHERE s.setdatabase = 0 AND s.setrole <> 0
          AND pg_get_userbyid(s.setrole) IN {_in(REQUEST_ROLES)} AND split_part(c, '=', 1) !~ '{NOT_CARRIED_SETTINGS}'""",
        f"""SELECT 7, CASE WHEN s.setrole = 0 THEN {_setting("DATABASE postgres")} ELSE replace({_setting("ROLE paas_role IN DATABASE postgres")},
          'ALTER ROLE paas_role', format('ALTER ROLE %I', pg_get_userbyid(s.setrole))) END
          FROM pg_db_role_setting s JOIN pg_database d ON d.oid = s.setdatabase, unnest(s.setconfig) c
          WHERE d.datname = current_database() AND split_part(c, '=', 1) !~ '{NOT_CARRIED_SETTINGS}'""",
        # last: from here on they fire
        """SELECT 8, format('SET ROLE %I; CREATE EVENT TRIGGER %I ON %s%s EXECUTE FUNCTION %s(); RESET ROLE;', pg_get_userbyid(e.evtowner), e.evtname, e.evtevent,
          coalesce(' WHEN TAG IN (' || (SELECT string_agg(quote_literal(t), ', ' ORDER BY t) FROM unnest(e.evttags) t) || ')', ''), e.evtfoid::regproc)
          || CASE e.evtenabled WHEN 'O' THEN '' ELSE format(' ALTER EVENT TRIGGER %I %s;', e.evtname, CASE e.evtenabled WHEN 'D' THEN 'DISABLE'
             WHEN 'R' THEN 'ENABLE REPLICA' ELSE 'ENABLE ALWAYS' END) END
          FROM pg_event_trigger e WHERE pg_get_userbyid(e.evtowner) !~ '^supabase_' AND NOT EXISTS (SELECT 1 FROM pg_depend d
            WHERE d.classid = 'pg_event_trigger'::regclass AND d.objid = e.oid AND d.deptype = 'e')"""))


def section_sql(storage: bool) -> str:
    """For the fingerprint: the same statements, as text."""
    return f"SELECT x FROM ({functions_sql()} UNION ALL {items_sql(storage)}) own"


def _one(x: str) -> str:
    """One statement that says so when it cannot be run, in place of ending the restore."""
    return (f"format($f$DO $paas_own$ BEGIN EXECUTE %L; EXCEPTION WHEN OTHERS THEN RAISE WARNING '{MARK} %% [%%]', left(%L, 160), SQLERRM; "
            f"END $paas_own$;$f$, {x}, {x})")


# A setting the project took away must be away in the copy too: a new engine comes with some.
RESET = f"""DO $paas_own$ DECLARE r record; BEGIN
  FOR r IN SELECT s.setrole, s.setdatabase, split_part(c, '=', 1) AS name FROM pg_db_role_setting s, unnest(s.setconfig) c
    WHERE split_part(c, '=', 1) !~ '{NOT_CARRIED_SETTINGS}' AND ((s.setdatabase = 0 AND s.setrole <> 0 AND pg_get_userbyid(s.setrole) IN {_in(REQUEST_ROLES)})
      OR s.setdatabase = (SELECT oid FROM pg_database WHERE datname = current_database()))
  LOOP
    EXECUTE CASE WHEN r.setrole = 0 THEN format('ALTER DATABASE %I RESET %I', current_database(), r.name)
      WHEN r.setdatabase = 0 THEN format('ALTER ROLE %I RESET %I', pg_get_userbyid(r.setrole), r.name)
      ELSE format('ALTER ROLE %I IN DATABASE %I RESET %I', pg_get_userbyid(r.setrole), current_database(), r.name) END;
  END LOOP; END $paas_own$;"""


def _script(head: str, query: str) -> str:
    """A dump part: psql reads the catalogs in the dump's own snapshot and writes the statements."""
    sql = f"SELECT {_lit(head)};\nSELECT {_one('x')} FROM ({query}) own ORDER BY n, x;"
    return ("set -eu\npsql -X -q -At -v ON_ERROR_STOP=1 <<SQL\nBEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY;\n"
            "${SNAPSHOT:+SET TRANSACTION SNAPSHOT '$SNAPSHOT';}\nSET LOCAL search_path = pg_catalog;\n"
            + sql.replace("\\", "\\\\").replace("$", "\\$").replace("`", "\\`") + "\nCOMMIT;\nSQL\n")


def dump_script(kind: str, storage: bool) -> str:
    pin = "SET search_path = pg_catalog;\n"
    if kind == "own_functions":
        return _script(f"-- functions of the project's in the schema auth\n{pin}SET check_function_bodies = off;", functions_sql())
    return _script(f"-- what the project added to the platform's schemas\n{pin}{RESET}", items_sql(storage))


def failed(stderr: str) -> list[str]:
    """The statements a restore could not run, each with the engine's reason."""
    return [x.split(MARK, 1)[1].strip()[:300] for x in stderr.splitlines() if f"WARNING:  {MARK} " in x]
