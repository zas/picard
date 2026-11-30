# Command engine

> STATUS: **experimental.** The command engine drives Picard without its GUI.
> This document is about its design: how it is built, and the "Roadmap" at the end, which is the design it is meant to
> grow into and is not implemented. How to use the shell, the only frontend today, is in
> [CommandShell.md](CommandShell.md).

## Overview

A command engine runs a vocabulary of commands (`file add`, `cluster`, `lookup`, `metadata show`, `save`,
...) against the working set of Picard, the same `Workspace` that the GUI uses.
The commands are written once and return structured results;
a frontend (today the interactive console, `picard-cli shell`) reads a line, runs the command, and renders the result.

The point is that what a command does is what the GUI does: it calls the same `Workspace` operations (`add_files`,
`move_files`, `cluster`, `save`, ...) and builds the same views of the data (`picard.tagdiff.build_tag_diff` for the
tags the metadata box shows), so the two cannot drift apart.

## Result contract

Selector-taking commands return a per-handle outcome list plus resolution info, distinguishing "resolved to empty" from
"had unresolved tokens". Must be serializable.

```text
EngineResult(
  ok         = True | False,
  items      = [ EngineItemResult(handle, path, status, data), ... ],
  resolved   = [handles...],     # what the selector matched
  unresolved = [tokens...],      # tokens matching no live entity (machine-actionable)
  mints      = [handles...],     # newly created handles
  message    = "...",            # optional human summary
  error      = "...",            # why the command failed (ok is False)
)
```

`unresolved` non-empty = the caller under-acted; `resolved == [] and unresolved == []` = valid, nothing matched.

An item's `handle` is the entity's stable identity. Its `path` (`a1.d2.t3`, `c1.f2`, `u.f1`, `c1.m2`; empty for albums
and clusters, which are reached by their handle) says where the entity sits *now*.
The dispatcher fills it in, so every command reports it; a consumer that keeps a reference across several commands
should keep the handle, and use the path to read or to type.

## How it is built

```text
Console (picard-cli shell) ── render ◄── EngineResult ◄── command ◄── dispatch ◄── line
                                                              │
                                                    EngineSession (interface)
                                                              │
                                            LocalEngineSession (headless)
                                            HandleRegistry · selectors · options
                                                              │
                                         Workspace / services / core (shared with the GUI)
```

Home: `picard/cli/engine/`; the console is `picard/cli/shell.py` with `render.py` and `completion.py`.

1. **HandleRegistry** (`handles.py`) — mint/resolve handles, weak references, stable ids, injected classifier.
2. **Selector parser + resolver** (`selectors.py`) and the **path navigator** (`navigation.py`) — the subset described
   in [CommandShell.md](CommandShell.md#handles-selectors-and-paths).
3. **`EngineSession` interface, command declaration and registry, serializable `EngineResult`** (`commands.py`,
   `result.py`). A command declares its name, its positional arguments, completion hints,
   its usage and a one-line description for the list of commands.
   It can also be declared `destructive`: an interactive frontend then asks for a confirmation before running it,
   unless `confirm off` turns off its `confirm_key` (by default the name of the command, with underscores).
   `topics.py` has the texts of the help topics, and `builtins/help.py` the `help` command,
   made for the registry it describes.
4. **`LocalEngineSession`** (`session.py`) — owns the handle registry, the resolver, the options of the session and the
   lookup candidates (held weakly per looked-up target), and drains async work with `run_until_idle`.
   A command that stops waiting reports it in its result (a message, and a `pending` / `timeout` status where the
   outcome is unknown) instead of looking successful.
5. **Dispatch** (`dispatch.py`) — command line to command invocation, always returning an `EngineResult`.
6. **Built-in commands** (`builtins/`) — a command is a function `(session, args) -> EngineResult`,
   declared where it is implemented:

   ```python
   @command('metadata show', help="...", args=('selector', 'tags'), arg_kinds=('selector', 'tag'))
   def _cmd_metadata_show(session, args): ...
   ```

The modules group them by what they act on: `listing` (`ls`, `tree`), `files` (`file add`, `save`, `move`, `remove`,
`trash`), `identify` (`cluster`, `cluster lookup`, `match`, `lookup`, `scan`, `album load`, `refresh`),
`versions` (`album versions`, `album switch`), `account` (`login`, `logout`), `usercollections` (`collection ls`, `add`,
`rm`), `metadata`, `option`, `disc`, `browse` (`url`, `open`), `confirm` and `console` (`shell get`, `set`, `remint`,
`history`). `helpers` has what they share, and importing the package declares them all in one registry.

### Implementation notes

**Handles.** Backed by weak references, so removed entities' handles stop resolving rather than leaking.
Implemented in `picard/cli/engine/handles.py` (`HandleRegistry`);
the prefix classifier is injected so new kinds need no registry change. What each prefix is taken from:

| prefix | source |
|--------|--------|
| `f` | `unclustered_files.files` |
| `c` | `clusters` |
| `a` | `albums.values()` |
| `t` | tracks within albums |
| `m` | lookup and scan output |
| `k` | `collection ls` output |
| `v` | `album versions` output |

**Selectors and paths.** The selector parser and resolver are in `picard/cli/engine/selectors.py`,
the path navigator in `navigation.py`. A resolution gives `(entities, unresolved)`.
A session provides the completion of paths through `path_of(handle)` (the path of an entity) and `path_segments(base)`
(what can follow a path).

**Help.** The text of a command is its docstring, written for the user, so there is one copy of it.
`help` is an engine command like the others and returns a result, so that any frontend can show it;
the quit and exit of the console are its own.

**Options.** The options of a session reuse the core's own pieces.
A session value is held by an in-memory "session" profile with the top priority, put in front of the user's profiles
with the overrides the options dialog uses, so `config.setting[...]` returns it like any profile's value and no other
code needs to know. The option registry gives each option's type, default and title,
and the option's own conversion and bounds check the value (`true`/`false` for a yes/no option, a number within its
range, comma-separated items or a JSON array for a list).

### Rules

- Commands return **structured, serializable `EngineResult`** objects and never print or touch transport.
  Only frontends render. A result is plain data, with no live object references, so that it can be serialized
  (`to_dict()`) or sent to another process.
- **Handles are the serializable proxy for entities.** A result references entities by handle string (`a1`),
  never by object.
- **Handles live engine-side.** The session that owns the entities owns the `HandleRegistry`.
- **`EngineSession` is an interface.** Commands are written against it and do not know which implementation they run on
  (see the Roadmap).

### Async model

A command = mutate the working set → drain async work → return a result.
`run_until_idle()` pumps the event loop until thread pools, pending web requests, fingerprinting and the batches still
to run settle (or a timeout, which the result reports). The caller sees a synchronous-looking command.

## Roadmap (not implemented)

What follows is the design the engine is meant to grow into.
It is a target contract, not a commitment to implement all of it.

### Two backends

One command vocabulary over **two interchangeable execution backends**:

- **Local / headless** (done) — commands run in-process against a `HeadlessTagger` + `Workspace`.
- **Remote / GUI** — the *same* commands sent to an already-running GUI Picard and executed against its live `Tagger` +
  `Workspace`; this backend could also trigger GUI-only actions (views, window, help, menu actions).

The commands are written against the `EngineSession` interface so that a `RemoteEngineSession` can satisfy it by
proxying to the GUI over the existing pipe/socket (which would need a response channel: it is one-way today).
Nothing else about the commands would change.

A command that only makes sense with a GUI (`window raise`, `play`, any `MainAction` chrome) would declare so,
and the local session would not offer it; that declaration is added with the first such command.

This would **replace the current remote-command system** (`picard/remotecommands/`, flat pipe verbs reaching into
`self.tagger.*`, still used by the GUI today): as the orchestration moves onto `Workspace`,
its handlers can become thin, and one console could do everything the `-e` remote commands do,
plus everything headless does.

A second frontend is an **AI agent over MCP**: structured tool calls instead of a REPL,
one tool per command (`album_show`, `metadata_add`), the same `EngineResult.to_dict()` as the payload.

### Naming: `<noun> <verb>`

Commands are meant to be `noun verb [args]`: `option set`, `metadata add`, `album show`, `cluster remove`,
`disc lookup`. Rationale: namespaces cleanly (no `set`/`get` collision between options and tags),
self-groups for help and discovery, and maps directly to MCP tool names.
It supersedes the flat vocabulary (`save a1` → `album save a1` / `file save`).

### Full selector grammar

```ebnf
selector  = term , { "," , term } ;
term      = [ "!" ] , atom ;                 (* ! = exclude *)
atom      = scoped | bare ;
scoped    = prefix , selement ;              (* a1, a1-3, a*  *)
bare      = selement ;                       (* 2, 1-3 — inherits sticky prefix *)
selement  = range | ordinal | "*" ;
range     = ordinal , "-" , ordinal ;        (* a1-3 *)
ordinal   = digit , { digit } ;
prefix    = "f" | "c" | "a" | "t" | "m" | "v" | "d" | "k" ;
```

Ranges are implemented (`a1-3`, `a1.t2-4`). The rest of the grammar is not:

- Exclusion: `a*,!3` is all albums but `a3`, a set difference over the whole expression.
- Sticky prefixes for bare ordinals: `a1,2,c3,4` is `a1,a2,c3,c4`.
- Metadata selectors: `prefix where <field>=<value>`.
- `d` as a handle kind for a disc ID / TOC. At the top level `d` stays reserved for the disc ID,
  and under an album it means a disc of the release.
- A separate token for "every file everywhere" (`files:all`).

### Capability taxonomy (TARGET — build incrementally)

Derived from Picard's full GUI action surface (`picard/const/actions.py` `MainAction`),
so the vocabulary is complete-by-construction.

The names below are the TARGET vocabulary. Commands already implemented keep their current names (see "Commands" in
[CommandShell.md](CommandShell.md)): `file save` is `save`, `file remove` is `remove`, `file trash` is `trash`,
`file scan` is `scan`, `album lookup` is `lookup`, `album refresh` is `refresh`, `disc lookup` is `disc read` and
`disc from-log` is `disc read-log`. Some commands have no entry in this vocabulary yet and keep the name they have:
`url`, `open`, `tree`, `album load`, `login`, `logout`, `confirm …` and `shell …` (they are about the account and the
console, not the working set).

#### Working-set nouns

| noun · verb | backing | mints | notes |
|---|---|---|---|
| `file add <path>...` | load files | `f` | ADD_FILES / ADD_DIRECTORY |
| `file save <sel>` | `File.save` | — | SAVE |
| `file remove <sel>` / `file trash <sel>` | Workspace.remove / trash_files | — | REMOVE / TRASH |
| `file move <sel> <target>` | Workspace move | — | |
| `file scan <sel>` | AcoustID fingerprint lookup | `m` | — |
| `file info <sel>` | technical + tag info | — | VIEW_INFO |
| `cluster <sel>` | Workspace clustering | `c` | CLUSTER |
| `cluster remove <sel>` | Workspace.remove_cluster | — | |
| `cluster lookup <sel>` | tag-based lookup | `m` | |
| `cluster submit <sel>` | submit as release | — | SUBMIT_CLUSTER |
| `album lookup <sel>` | metadata lookup | `m` | |
| `album save/remove/refresh <sel>` | File.save / remove_album / reload | — | REFRESH |
| `album versions <sel>` | release-group versions | `v` | ALBUM_OTHER_VERSIONS (done) |
| `album switch <a> <v>` | switch_release_version | — | (done) |
| `track show <sel>` / `track move` | — | — | |
| `metadata show <sel> [tag...]` | orig/new tags | — | the metadata-box equivalent (done) |
| `metadata set/add/rm-value/rm <sel> <tag> [value...]` | apply_tag_values / merge_values (done) | — | multi-value via list, not joiner |
| `cover show/set/rm/export <sel>` | cover art | — | the cover-art-box equivalent |
| `candidate ls/show <sel>` | — | — | produced by lookup/scan/search |
| `match <target> <m>` | apply candidate (move_files_to_album/…) | `a` | |
| `ls [sel]` | session view | — | |

#### Identify / submit

| noun · verb | backing | mints | notes |
|---|---|---|---|
| `disc lookup` | read drive (discid) → MB | `m`/`d` | CD_LOOKUP — needs a disc drive, which a headless session may not have |
| `disc from-log <file>` | parse rip log | `m`/`d` | DISCID_FROM_LOGFILE |
| `disc from-tags <sel>` | derive TOC from tags | `m`/`d` | DISCID_FROM_TAGS |
| `search album/track/artist <query>` | MB search | `m` | ALBUM/TRACK_SEARCH |
| `acoustid submit <sel>` | submit fingerprints | — | SUBMIT_ACOUSTID |
| `isrc submit <sel>` / `isrc lookup` | ISRC | — | SUBMIT_ISRC / LOOKUP_ISRC |
| `fingerprint <sel>` / `analyze <sel>` | compute fingerprints | — | GENERATE_FINGERPRINTS / ANALYZE |

#### Session / config / collections

| noun · verb | backing | notes |
|---|---|---|
| `session save/load <path>` / `session new` | picard/session + clear_session | SAVE/LOAD/NEW_SESSION |
| `option set/get/unset/ls <key> [val]` | `config.setting[...]` | — |
| `profile ls/use/show <name>` | option profiles | existing CLI machinery |
| `plugin ls/install/remove/update` | plugin manager | existing `picard-cli plugins` |
| `collection ls/add/rm` | MB user collections (done) | OPEN_COLLECTION_IN_BROWSER etc. |
| `collection show <k>` | the releases of a collection, from MusicBrainz (not done, see "Possible improvements") | needs a core wrapper of `get_collection` with paging |

#### GUI-only (a remote session only)

`view metadata/coverart/filebrowser show|hide`, `window raise/close`, `help show`, `play <sel>` / `play external`,
`browser lookup <sel>`, `similar-items search`, plus any remaining `MainAction` chrome
(about/donate/report-bug/check-update). These drive the running GUI;
a local (headless) session has no GUI to drive, so these would not exist there.

### Unifying insights

- `lookup` / `scan` / `search` / `disc lookup` all PRODUCE candidates (`m*`), auto-applying the top match but leaving
  the rest addressable; `match` ACCEPTS one. `album versions` / `album switch` are the separate same-release-group
  mechanism.
- `metadata show`, `set`, `add` and `rm` (done) are the metadata-box equivalent; `cover …` the cover-art-box equivalent.
  Backed by core `Metadata` (`getall`, `set`, `add`, `delete`) and the shared tag diff,
  so console and GUI show the SAME diff. For an agent, `metadata show` is "preview exactly what a save will change"
  before `album save`.

### Options model

- Session-global: `option set/get/unset`. Affects the whole session.
- Per-command flags only where an op has a genuine one-shot variant (`album save a1 --no-rename`),
  declared as command params so MCP gets tool params and the console gets `--flags`.
  The long tail stays in `option set`.
- `profile use <name>` reuses existing profile machinery.

### Worked examples

These use the TARGET names (`album lookup`, `album save`, `cluster f*`), and the output is illustrative:
it is not what the console prints today (see "Commands" in [CommandShell.md](CommandShell.md) for the names that exist).

Console (local or remote, identical):

```text
picard> file add ~/Music/incoming/*.flac
added 14 files → f1–f14
picard> cluster f*
→ c1 (Radiohead – OK Computer, 12), c2 (unknown, 2)
picard> album lookup c1        # cluster → candidates
c1 → m1 ★auto→a1 (0.94), m2 (0.88), m3 (0.41)
picard> match c1 m2
c1 → a2, 12/12
picard> metadata show a2       # the metadata-box equivalent
  title/… orig vs new vs Δ …
picard> metadata set t3 title "Paranoid Android"
picard> album save a2
```

MCP (agent):

```jsonc
→ cluster({"selector":"f*"})
← {"mints":["c1","c2"], "items":[{"handle":"c1","title":"OK Computer","file_count":12}, …]}
→ album_lookup({"selector":"c1"})
← {"items":[{"handle":"c1","candidates":[
     {"handle":"m1","mbid":"dd66…","score":0.94,"applied":true,"album":"a1"},
     {"handle":"m2","score":0.88}]}]}
→ metadata_show({"selector":"a1"})
← {"items":[{"handle":"t1","tags":{"title":{"orig":["Pyramid Song"],"new":["Airbag"],"status":"changed"}, …}}]}
→ album_save({"selector":"a1"})
← {"items":[{"handle":"a1","saved":12}], "unresolved":[]}
```

### Possible improvements

To the login of the shell: finishing the login as soon as the browser comes back, without a second `login`;
the device authorization flow of OAuth, made for machines without a browser, if MusicBrainz offers it;
tokens kept for the session only, so that a login does not touch the configuration;
and retrying a refresh with the token another process stored, before forgetting it.

To the collections:

- `collection show <k>`: the releases of a collection, one line each (the `release:<mbid>` reference, title, artist,
  date, country, format, tracks, and the handle of the album when it is loaded).
  MusicBrainz gives them 100 at a time (`mb_api.get_collection(id, handler, limit, offset)`, which has no caller yet),
  so it needs a function of `picard/collection.py` that fetches every page and calls back with the releases or an error,
  as `load_user_collections` does. Large collections take many requests, paced by the rate limit of the web service:
  a `--limit` may be needed.
- With the contents known, the collection knows which releases it holds, so `collection ls` and `collection add` no
  longer depend on the albums having been loaded while logged in.
- `collection load <k>`: load the releases of a collection as albums (today, `album load release:<mbid>` for each one).

### Not done yet

The rest of the catalog, `RemoteEngineSession` and the pipe response channel, GUI-only commands, `collection show`,
sessions, profiles, the MCP frontend, restoring the original value of a tag, and the cover art.
