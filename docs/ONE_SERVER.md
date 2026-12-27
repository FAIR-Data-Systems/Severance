<img src="./SeverenceSMW.png"/>

# Severance: Secure SPARQL Service

# Running External, Internal, a facade and the triplestore on ONE server

**Read this if Severance and its triplestore share one machine.** The design Severance was built for
puts External and Internal on *separate* servers, in separate network zones -- see
[Installing External](../external/README.md) and [Installing Internal](../internal/README.md). That is
still the strongest setup. But many projects run everything on one server: External, Internal, a
facade (such as `shallot-facade`) and the Virtuoso that holds the data. This guide shows how to do that
safely, with Docker networks. It adds no container and no image to scan.

**External on another server, Virtuoso on Internal's?** Then you only need the
`severance-triplestore` part: see "Virtuoso in a container on THIS server" in
[Installing Internal](../internal/README.md).

**The result:** only the facade can be reached from outside, through your reverse proxy. External has
no port at all. Virtuoso has no port at all. Internal can reach both, and nothing else can reach
Virtuoso.

## Rule 1: NEVER use `localhost` inside a container

**Inside a container, `localhost` is the container itself -- NOT your server!** A facade with
`SEVERANCE_URL=http://localhost:3000` is calling itself. An Internal with
`TRIPLESTORE_URL=http://localhost:8890/...` is looking for Virtuoso inside its own container. Both
fail, and the second one fails quietly: **Internal then sends back an EMPTY answer, which looks exactly
like "no data matched".** Containers on the same server talk to each other by *name*, over a shared
Docker network, as below.

## The layout

    internet --> your reverse proxy (on the host, with HTTPS)
                   |
                   v  127.0.0.1:4567 (the facade's ONLY port)
    +------------- network "severance" ------------------------+
    |  facade  -->  External (name: severance-external,         |
    |                         NO port)                          |
    |                  ^                                        |
    |                  |  Internal calls OUT to External        |
    |               Internal (fixed address 172.30.0.10)        |
    +------------------|----------------------------------------+
                       |
    +------------- network "severance-triplestore" (internal) -+
    |               Internal  -->  Virtuoso (name: triplestore, |
    |                                        NO port)           |
    +-----------------------------------------------------------+

| Container | Can be reached from outside the server? | Can reach |
| --- | --- | --- |
| Facade | Only through the reverse proxy (its port is on `127.0.0.1`) | External |
| External | **No** -- no port | Nothing (it only answers) |
| Internal | **No** -- it never listens | External, Virtuoso |
| Virtuoso | **No** -- no port | Nothing on `severance-triplestore` (an *internal* network) |

**Virtuoso is NOT on the `severance` network, and must never be!** External and the facade face the
internet. The whole point of Severance is that nothing on their side can reach the triplestore.

## Step 1: create the two networks (once)

    docker network create --subnet 172.30.0.0/24 severance
    docker network create --internal severance-triplestore

- The fixed subnet lets you pin Internal's address, so External's IP filter can name it exactly.
  **If `172.30.0.0/24` is already used on your server** (`docker network inspect $(docker network ls -q)
  --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}}{{end}}'`), pick another free private range, and
  use it consistently below.
- `--internal` means nothing on `severance-triplestore` can reach the internet. Internal still reaches
  External through the `severance` network.

## Step 2: External

**`docker-compose.yml`** -- External publishes no port, and joins `severance` under the name
`severance-external`:

```diff
     mem_limit: 512m
     cpus: 1
-    ports: ["3000:3000"]
     env_file:
       - .env
     volumes:
       - "./data:/data"
       - "./queries-metadata:/queries-metadata"
     environment:
       - RACK_ENV=production
       - APP_ENV=production     # both for redundancy
+    networks:
+      severance:
+        aliases: [severance-external]
+
+networks:
+  severance:
+    external: true
```

**`.env`** -- only Internal's pinned address may call Internal's routes:

```diff
-ALLOWED_INTERNAL_IPS=192.168.1.100
+ALLOWED_INTERNAL_IPS=172.30.0.10
```

(An `.env` made from an older template may say `172.31.0.1,127.0.0.1,::1,192.168.1.100`: replace the
whole line.)

**Remove every other entry, including `127.0.0.1` and any `172.x.0.1`.** An address ending in `.0.1` is
a Docker *gateway*: traffic that comes in through a published port can arrive from it, and in some
Docker setups that includes requests from outside the server (see the "failed-login throttle" note in
[Installing External](../external/README.md)). Pinned to one address, a stolen `INNIE_TOKEN` is
refused with `403` from anywhere else -- including from the facade's own container.

**If External was reachable before** (a published port, or a reverse-proxy site for it), remove that
site from your reverse proxy: nothing outside Docker can reach External any more, and nothing needs to.

## Step 3: the triplestore (Virtuoso)

Virtuoso joins `severance-triplestore` under the name `triplestore`. For a **Rare2FAIR Internal** or
**Sextans Fix** install, follow "Letting Severance Internal query this Virtuoso" in its own install
guide: it has the exact change to the generated compose file, and the commands to create the read-only
account. For any other Virtuoso container, add this to its service in `docker-compose.yml`:

```diff
     networks:
-      - default
+      default: {}
+      severance-triplestore:
+        aliases: [triplestore]
+
+networks:
+  severance-triplestore:
+    external: true
```

(Keep the networks it already had. If it had no `networks:` at all, it was on `default`. The
top-level `networks:` block goes at the end of the file; if the file already has one, add
`severance-triplestore` to it.) If more than
one triplestore joins `severance-triplestore`, give each its own name (e.g. `skg-virtuoso`), and use
that name in Internal's `TRIPLESTORE_URL`.

**Then remove Virtuoso's published ports** (`8890`, `1111`), or bind them to `127.0.0.1`
(`"127.0.0.1:8890:8890"`) if you still use the Conductor -- reach it then through an SSH tunnel
(`ssh -L 8890:localhost:8890 you@server`). An open `8890` serves the anonymous `/sparql` endpoint to
the whole internet.

**The read-only account.** Internal must use a Virtuoso account that can READ and nothing else --
never `dba`. As `dba`, with Virtuoso's `isql` inside its container:

    docker compose exec -T virtuoso isql 1111 dba '<dba password>' <<'EOF'
    DB.DBA.USER_CREATE('severance', '<a new password>');
    GRANT SPARQL_SELECT TO "severance";
    DB.DBA.RDF_DEFAULT_USER_PERMS_SET('severance', 1);
    EOF

The three lines create the account, let it use the SPARQL endpoints, and let it read every graph. It
cannot write: an `INSERT` with it is refused (`SR186: No permission`). (With the Conductor instead:
create the account and save it FIRST, then edit it to add the permissions -- set in the same save, they
don't stick.)

## Step 4: Internal

**`docker-compose.yml`** -- Internal joins both networks, at a fixed address on `severance`:

```diff
     env_file: .env
     user: "${UID:-1000}:${GID:-1000}"
+    networks:
+      severance:
+        ipv4_address: 172.30.0.10
+      severance-triplestore: {}
+
+networks:
+  severance:
+    external: true
+  severance-triplestore:
+    external: true
```

**`.env`** -- both addresses are container names, never `localhost`:

```diff
-EXTERNAL_URL=http://192.168.1.50:3000
-TRIPLESTORE_URL=http://192.168.1.60:8890/sparql-auth
-TRIPLESTORE_USER=<your Virtuoso read-only username>
-TRIPLESTORE_PASS=<your Virtuoso read-only password>
+EXTERNAL_URL=http://severance-external:3000
+TRIPLESTORE_URL=http://triplestore:8890/sparql-auth
+TRIPLESTORE_USER=severance
+TRIPLESTORE_PASS=<the password you gave the read-only account>
```

`EXTERNAL_URL` uses port `3000`, External's port *inside* its container, whatever port it used to be
published on.

## Step 5: the facade

The facade's own README covers its settings. For this layout, in its **`docker-compose.yml`** (shown
for `shallot-facade`; `beacon-facade` is the same with its own variable names):

```diff
     ports:
-      - "${SHALLOT_FACADE_PORT:-4567}:${SHALLOT_FACADE_PORT:-4567}"
+      - "127.0.0.1:${SHALLOT_FACADE_PORT:-4567}:${SHALLOT_FACADE_PORT:-4567}"
     env_file:
       - .env
     environment:
       - RACK_ENV=production
       - APP_ENV=production     # both for redundancy, matching external/docker-compose.yml
-    extra_hosts:
-      - "host.docker.internal:host-gateway"
+    networks: [severance]
+
+networks:
+  severance:
+    external: true
```

and in its **`.env`**:

```diff
-SHALLOT_FACADE_SEVERANCE_URL=http://localhost:3000
+SHALLOT_FACADE_SEVERANCE_URL=http://severance-external:3000
```

`127.0.0.1` means only the server itself -- your reverse proxy -- can reach the facade's port. Point the
proxy's site for the facade (e.g. `https://shallot.example.org`) at `http://127.0.0.1:4567`.

## Step 6: start, in this order

1. Virtuoso, then External, then Internal, then the facade: `docker compose up -d` in each folder.
   **Editing `.env` or `docker-compose.yml` does nothing until you run this again.**
2. **Internal's log** should list your queries, then poll:

       docker compose logs --tail=20 internal

   You want `✓ Registered N queries` and `Polling for new jobs at ... severance-external:3000 ...`.
3. **The facade** should list the same queries: `curl -s http://127.0.0.1:4567/openapi.json`.
4. **Call one query through the facade** with a value you KNOW has data, and check you get rows.

## Check that it is locked down

From another machine, all of these must FAIL to connect:

    curl -m 5 http://<server>:3000/severance     # External
    curl -m 5 http://<server>:8890/sparql        # Virtuoso
    curl -m 5 http://<server>:4567/              # the facade, bypassing your proxy

and these show who is on each network:

    docker network inspect severance --format '{{range .Containers}}{{.Name}} {{.IPv4Address}}{{"\n"}}{{end}}'
    docker network inspect severance-triplestore --format '{{range .Containers}}{{.Name}} {{.IPv4Address}}{{"\n"}}{{end}}'

`severance`: the facade, External, and Internal at `172.30.0.10`. `severance-triplestore`: Internal and
Virtuoso, and nothing else.

## When it doesn't work

| What you see | Cause |
| --- | --- |
| Every answer is EMPTY (HTTP 200, no rows), even for values that have data | **Internal cannot reach the triplestore.** Internal's log says `Failed to reach triplestore`. Check `TRIPLESTORE_URL` (not `localhost`!), that both containers are on `severance-triplestore`, and that Internal was recreated after the change. `docker compose exec internal getent hosts triplestore` must print an address. |
| The facade lists no queries / `ECONNREFUSED` in its log | The facade's `..._SEVERANCE_URL` is wrong -- most often `localhost`. |
| External logs `403` every time Internal polls | Internal is not at the address in `ALLOWED_INTERNAL_IPS` (check `ipv4_address`, and that Internal was recreated). |
| External logs `Auth failed` every time Internal polls | Internal's `INNIE_TOKEN` differs from External's. |
| `Address already in use` / `Pool overlaps` when creating `severance` | That subnet is taken on this server: choose another (Step 1). |
| Virtuoso: `SQ033: SELECT access denied` for the read-only account | It is missing its permissions -- rerun the three `isql` lines (Step 3). |

**Logs with old `docker-compose` (v1):** it has no `logs --since`. Use
`docker logs --since 10m <container name> 2>&1` instead (the `2>&1` matters: most messages go to
stderr).

## Tested

This layout was tested end to end on 2026-12-27 with the images pinned in this repository at that date
(`sevexternal`/`sevinternal` `2026-11-26`, `shallotfacade` `2026-12-17`, and the `virtuoso` image of
Sextans Fix and Rare2FAIR Internal, `2026-12-17`), with Virtuoso's anonymous reads locked down as those
installers do:

- a query through the facade returned its rows (CSV);
- the read-only account could read with Digest authentication; its `INSERT` was refused; Basic
  authentication was refused (`401`);
- External and Virtuoso could not be reached from the host; the facade's container could not even
  resolve Virtuoso's name;
- a container on the `severance` network holding the real `INNIE_TOKEN` got `403` from Internal's route,
  because its address was not the pinned one.

The same layout runs in production for the SIMPATHIC project (an older Virtuoso image, with a
non-internal `severance-triplestore` network).
