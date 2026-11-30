# The shell: `picard-cli shell`

> STATUS: **experimental.** Commands and behavior may change without notice.

`picard-cli shell` is an interactive console that drives Picard without its GUI: it adds files, clusters them,
looks them up on MusicBrainz, shows and edits their tags and saves them.
It runs the same operations as the GUI, on the same working set, so what a command does is what the GUI does (for the
tags, the same tag diff as the metadata box shows).

```text
$ picard-cli shell
picard> file add ~/Music/incoming/*.flac
picard> cluster
picard> cluster lookup
picard> metadata show c1.f1
picard> save
```

`help` lists the commands, `help <command>` explains one. How the shell is built, and where it is meant to go,
is in [CommandEngine.md](CommandEngine.md).

## Plugins

Plugins of Picard 3 can extend the shell as they extend the GUI: new file formats, metadata processors that change tags
while albums load, script functions and the like.

What a plugin does in the shell is the same as in the GUI (a processor changes the tags that `metadata show` then
displays), except for what needs a window: actions, menu entries and options pages are ignored.

A plugin runs in the shell only if its author declared that it works without the GUI,
with `interfaces = ["qt-gui", "headless"]` in its `MANIFEST.toml` (see `interfaces` in
[MANIFEST.md](PLUGINSV3/MANIFEST.md)). A plugin that declares only `qt-gui` (the default) is not active in the shell,
even if it is installed and enabled. `picard-cli plugins list` shows the interfaces of each plugin (`Interfaces: ...`).

- The enabled plugins that declare `headless` are loaded once, before the first command.
  A plugin that fails to load, or that was blacklisted and disabled, is reported by a warning at startup,
  and the shell starts without it.
- A plugin that does not declare `headless` is not loaded, but stays installed and keeps its state.
  Whether a plugin is enabled is shared by the GUI and the shell, there is no separate setting for the shell.
- `picard-cli shell --no-plugins` (`-P`) loads none, which is the way to tell whether a result comes from a plugin or
  from Picard itself.
- The shell has no plugin command: install, enable, disable and update plugins with `picard-cli plugins` (or the GUI),
  before starting the shell or in another terminal, then restart the shell, as plugins are loaded only at its start.

## Commands

| command | what it does |
|---|---|
| `ls [sel]` | list top-level entities (or the selection) with their handles |
| `tree [sel]` | the working set as an indented tree, like the GUI panes |
| `file add <path>...` | load files, directories and globs, in filename order like the GUI; applies the GUI's ignore rules and placement policy (files with MusicBrainz IDs go to their album or track, `cluster_new_files` and `analyze_new_files` are honoured); skips files already loaded, and unsupported files it finds in a folder (one named explicitly is reported); a path that exists is taken as it is (`[1998]` in a folder name needs no escaping), `*`, `?` and `[...]` only act as a pattern when no such path exists |
| `cluster [sel]` | group files (default: unclustered) into clusters; a cluster stands for its files, an album or a track is refused (name its files, `a1.f*`) |
| `cluster lookup [sel]` | search MusicBrainz for clusters, auto-apply the best match, expose the alternatives as `m` handles (the console lists the best 10; `ls c1.m*` lists them all) |
| `match <cluster> <m>` | apply another candidate of that cluster |
| `lookup [sel]` | metadata lookup (autotag) of the selected objects |
| `url <sel\|mbid>...` | print the address of the MusicBrainz page of objects (release, recording, collection, or the tag lookup of a file or cluster that is not matched), on the server of the configuration; a MusicBrainz reference is accepted as well as an object |
| `open <sel\|mbid>...` | the same, and open the pages in a web browser (at most `open_max` at once, see `shell get`); if none can be started the addresses are shown |
| `refresh [sel]` | load the selected albums (and standalone recordings) again from MusicBrainz, like the Refresh action of the GUI (all the albums without a selector) |
| `scan [sel]` | identify files by AcoustID fingerprint |
| `album load <mbid\|url>` | load a release as an empty album; the reference may be a bare MBID, `release:<mbid>` or a MusicBrainz release URL |
| `album versions <album>` | list the other releases of the release group of an album, as the "Other versions" menu of the GUI does and in the same order (as many tracks as the album first, then the preferred countries and formats); each gets a `v` handle and the one the album is now is marked; requested from MusicBrainz the first time |
| `album switch <version>` / `album switch <album> <version\|mbid>` | switch an album to another release of its release group (`v2`, `a1.v2` — which say the album, so it can be left out — an MBID, `release:<mbid>` or a URL); the files are matched again to its tracks. The album keeps its handle unless that release is already loaded: the files go to that album, which is reported |
| `login [address]` | log in to MusicBrainz: `login` prints the address to open and, once Picard is authorized in the browser, finishes the login; `login <address>` finishes it with the address of the redirect when the browser is on another machine (see Account below) |
| `logout` | log out and revoke the authorization on MusicBrainz, for every Picard that uses it (destructive) |
| `collection ls` | the release collections of the user (needs a login), with a `k` handle each, their size and the albums of the working set that are in them |
| `collection add <k> <albums>` | add the releases of albums to a collection |
| `collection rm <k> <albums>` | remove the releases of albums from a collection |
| `disc read [device]` | read the TOC of the CD in a drive (by default the first of the `cd_lookup_device` option, as the GUI does) and load the matching release (when a single release matches; with several nothing is loaded, as there is no dialog to choose) |
| `disc read-log <path>` | the same from a CD ripper log file |
| `disc read-tags <sel>` | the same from the disc information in the tags (`itunes_cddb_1`) of the files of the selection, which are matched to the release; needs no drive |
| `save [sel]` | write tag changes to disk, renaming and moving the files as the options say (confirmed, as in the GUI, unless `confirm off save`) |
| `metadata show <selector> [tag...]` | the tags of files, tracks, albums or clusters, as the metadata box shows them when they are selected; a tag is a name or a pattern (see below) |
| `metadata set <selector> <tag> <value>...` | set a tag, replacing its values (see below) |
| `metadata add <selector> <tag> <value>...` | add values to a tag, after the ones it has |
| `metadata rm-value <selector> <tag> <value>...` | remove values from a tag; a tag left with none is removed |
| `metadata rm <selector> <tag>...` | remove tags, by name or pattern |
| `move <sources> <destination>` | put files into a track (`a1.d2.t3`), a cluster, an album (matched to its tracks) or a bucket (`u`: the files that are in no cluster, `a1.u`: the files of an album not matched to a track), as dropping them in the GUI does (several files dropped on a track go to the following tracks of the album); the last word is the destination |
| `confirm ls [key...]` | list the confirmations the console asks for before a destructive command, keyed by the name of the command (`option_save` for `option save`), with the commands that ask and where the state comes from |
| `confirm on <key...\|all>`, `confirm off <key...\|all>` | ask or stop asking, for the confirmations named or `all` of them, for this session only (`confirm off save trash`, `confirm off all`) |
| `confirm save [key...]` | write the confirmations set in this session to the configuration, in the option `shell_confirmations_off` (destructive) |
| `shell get [name]` | show the settings of the console: `open_max` (the most pages `open` opens at once, 5) and `minted_max` (the most handles written after `minted:`, 12); a number, `-1` for no limit |
| `shell history [count\|clear]` | list the lines typed in the console, numbered (the last `count`), or forget them all, in the console and in the history file |
| `shell remint [kind]...` | mint the handles of a kind (`f`, `c`, `a`, `t`, `m`, `v`, `k`) again from 1 when no object of that kind is left, else it is reported as `in_use` and nothing changes; without a kind, all are tried |
| `shell set <name> <value>` | set a setting of the console for this session only, nothing is written to the configuration (`shell set open_max 10`) |
| `option ls [pattern]` | the options not at their default, or those matching a pattern, with where each value comes from |
| `option get <name>` | one option: value, default, type, title and source |
| `option set <name> <value>` | set an option for this session only |
| `option unset <name>` | forget the session's value of an option |
| `option save [name...]` | write the options set in this session to the configuration (destructive) |
| `remove <sel>` | drop objects from the working set (never touches disk) |
| `trash <sel>` | move the files of the selection to the system trash (destructive) |
| `help [topic]` | list the commands and topics, or explain a command (`help move`), a group of commands (`help option`) or a topic (`help selectors`, `help paths`, `help tags`, `help quoting`) |

Names are currently a mix of flat (`save`, `remove`, `trash`, `scan`, `lookup`) and `noun verb` (`cluster lookup`,
`disc read`, `option set`, `metadata show`). The `noun verb` form is the direction (see the Roadmap in
[CommandEngine.md](CommandEngine.md)); the final names are not decided.

### Help

`help` lists the commands, each with a one-line description, and the topics.
`help <command>` shows how to write the command (its usage, where `<x>` is required, `[x]` optional and `x...` can be
repeated) and explains it, with examples.

`help <group>` lists the commands of a group, and `help cluster` shows the command and the ones that go with it
(`cluster lookup`). The topics explain what is the same for every command: `selectors`, `paths`, `tags` and `quoting`.
Tab completes the names.

### The console

The console starts with a warning that it is experimental. After a command that creates objects it prints their handles
on a line `minted: f1-14, c1` (a run of numbers is written as a range; at most `minted_max` of them, see `shell get`).

A command that takes more than half a second shows a spinner with what it waits for, on the error stream:
it is not shown when the output has no color (`--no-color`, `NO_COLOR`) or is not a terminal,
and it uses ASCII frames when the terminal cannot show the others.

Besides the commands, the console has a few things of its own: `quit` and `exit` (or Ctrl-D) leave,
Ctrl-C cancels the line being typed or the command that runs (at a confirmation question it counts as "no").

A command declared destructive (`save`, `trash`, `logout`, `option save`, `confirm save`) is confirmed first
(`confirm off save` turns off the confirmation of `save` for the session, and `confirm save` keeps that setting for the
next sessions).

The up and down keys recall the lines typed, also those of the previous sessions: as in a shell,
the history is kept in a file, readable by the user only, and an empty line, a line typed twice in a row and a line that
starts with a space are not kept, and neither is `login <address>`, which holds the authorization code of the login.

Several consoles can run at once: as bash does with `histappend`, each one adds the lines of its session to the file
when it ends (under a lock, except on Windows), and the file is then cut to its size,
so the lines of the others are not lost; a console that is running does not see the lines of the others until the next
one starts.

`shell history` lists the lines, and `shell history clear` forgets them, for a line that should not have been kept.
Two environment variables change how the history is kept:

| variable | default |
|---|---|
| `PICARD_SHELL_HISTORY_FILE` | `shell_history` in the folder of the data of Picard (`~/.local/share/MusicBrainz/Picard` on Linux, `~/Library/Application Support/MusicBrainz/Picard` on macOS, `%APPDATA%\MusicBrainz\Picard` on Windows) |
| `PICARD_SHELL_HISTORY_SIZE` | the most lines kept, 1000; 0 keeps none, a negative number has no limit |

A line that starts with `!` is given to the shell of the system as it is, with the terminal of the console:
`!ls ~/Music/incoming`, `!mkdir /tmp/out`, `!sha256sum *.flac | sort`.
A command that fails is followed by its exit status.

Each of them runs in a shell of its own, which could not change the directory of the console,
so `!cd <directory>` is done by the console itself: the commands that follow start from there,
and so do a relative path given to `file add` and the completion of paths.

`!cd` alone goes home and `!cd -` back. A `cd` among other shell commands (`!cd /tmp && ls`) is the shell's and changes
nothing for the console. After the command, Tab completes paths.

### Tags

`metadata show <selector> [tag...]` shows what the metadata box of the GUI shows when the entities of the selection are
selected there (it builds the same tag diff, `picard.tagdiff.build_tag_diff`, so the two cannot differ):

```text
picard> metadata show f1
f1  u.f1  shown  title=Song  filename=a.flac
    title      Song
    artist     Old Name -> New Name
    album      + Some Album
    genre      - Rock
    ~filepath  /music/a.flac
    ~length    3:05
```

A file has the tags it was loaded with and the ones it would be saved with, so a tag is reported as unchanged,
`->` changed, `+` added or `-` removed.

A track, an album or a cluster stands for its files (an album for the files of its tracks, a track without a file for
itself), as in the GUI, and the values that differ between them are grouped: `title  (different across 3 items)`.

Use a path to look at one file (`metadata show c1.f2`). The tags are the visible ones,
in the order of the box (the top tags first), and the length and the name the file would be saved with (`~length`,
`~filepath`).

A tag is not an entity, so it has no handle and is not part of the selector: it is a separate word after the selector.
This is why the selector must be a single word here (`f1,f2`, not `f1, f2`).
A tag is its name, or a pattern with `*`, `?` and `[...]` (`artist`, `musicbrainz_*`, `performer:*`: the colon is part
of the name of some tags).

Without a tag, all those the box shows are listed; a pattern that matches nothing is reported.

`metadata set`, `add` and `rm` change the tags the way the metadata box does (they use the same helpers,
`picard.tagdiff.apply_tag_values` and `merge_values`): the values that would be saved change,
and nothing is written to disk until `save`, so `metadata show` shows the result as changed, added or removed.
A track, an album or a cluster is changed together with its files, as in the GUI.

Each word after the tag is one value (quote a value with spaces, see `help quoting`; `metadata set c1 genre Rock Pop`
gives two values; the words given to a tag that holds a single value, such as `title`, are joined with a space,
so `metadata set f1 title A Song` sets `A Song`), `add` does not repeat a value that is there,
and `rm-value` takes values out of a tag (one that is left with none is removed, as `rm` does).

A value is never split on a semicolon: `show` joins the values with `;` and a space to display them,
so `Rock; Pop` is one value when it was set as one, and the result of `show` carries the values as lists (`orig_values`
and `new_values`) for a frontend that needs them, unless the files of a selection do not agree on them.

A tag to set is a name, not a pattern, and cannot start with `~` (those are variables of the scripts);
`rm` takes patterns, and leaves the tags that cannot be removed (the length and the file path).

A file whose format cannot hold a tag is left alone and reported as `unsupported`.

### Account

`login` and `logout` give the shell the account of MusicBrainz, which the collections need (`collection ls`,
`add` and `rm`, which also need the option `enable_user_collections`, on by default).

MusicBrainz ends a login by sending the browser back to Picard on the loopback address (`http://127.0.0.1:<port>/auth`,
a port of the range of the browser integration); it no longer shows a code to copy.
`login` listens there, for that redirect only, and prints the address to open.
Once Picard is authorized in the browser, `login` again finishes the login and reports the user name.

When the browser runs on another machine (the shell is used over ssh), the redirect cannot reach the shell and the
browser shows an error page: its address holds the code, and `login <address>` finishes the login with it.
Forwarding the port over ssh works too.

- The tokens are stored in the configuration, as the GUI does.
  So logging in from the shell logs in every Picard that uses the same configuration,
  and a login made by the GUI is used as it is. This is the one deliberate write to the configuration besides
  `option save`; use a scratch configuration (`picard-cli -c ...`) to keep them apart.
- The login has to be finished in the same shell session that printed the address: the secrets that bind them (PKCE,
  and the state) are kept in memory.
- `logout` revokes the whole authorization on MusicBrainz, so every Picard that uses it is logged out.
  The console asks to confirm.
- With the GUI and the shell running on one configuration at the same time, MusicBrainz may issue a new refresh token on
  each use, so one process can invalidate the token of the other;
  a refresh that is rejected logs the user out in that configuration.
- A collection knows which releases are in it only through the albums loaded while logged in:
  an album loaded before the login is not shown in its collections by `collection ls`,
  though `collection rm` works on it. `collection add` skips the releases a collection is known to hold,
  and the sizes shown are those MusicBrainz gives after each change.
- Without a login, a request that needs one goes on without the user's data instead of waiting for a login nobody can
  give.

### Options

Behavior that depends on settings (where `save` puts files and how it names them, what `file add` ignores,
how lookups are scored, ...) is controlled with the `option` commands.

The rule is that **nothing is written to the configuration unless you ask**: `option set` changes the option for the
session only, so an experiment cannot change the settings the GUI uses, and `option save` is the one deliberate way to
keep a value (it is confirmed by the console, and written as the GUI would: into the profile that sets the option if
there is one, else into the configuration).

Each option is reported with where its value comes from, which answers "why is `save` moving my files?": `session`,
`profile <title>`, `config` (stored in the configuration file) or `default`.
`option ls` without a pattern lists only the options that are not at their default.

A session value can be set for the options that take part in profiles.
Interface and plugin state, the scripts and the AcoustID and fpcalc settings can be shown but not changed for a session;
set them in the configuration file.

To try things on files without any risk, work on a copy of the files, and start the shell on a scratch configuration so
that no setting of yours applies: `picard-cli -c /tmp/scratch.ini shell`, then set what is needed with `option set`.

A fresh configuration has none of your settings (for instance the conversion of punctuation to ASCII),
so results can differ from your usual ones.

## Handles, selectors and paths

Working-set entities get **session-local handles**: a type prefix + a monotonically increasing ordinal,
minted when the entity enters the session.

Handles are stable ids, never positions: removing `a3` then `a4` does *not* renumber the others,
and an id is never reused within a session, unless `shell remint` is asked to mint a kind from 1 again,
once none of that kind is left (the ones that are there are never renumbered).

| prefix | entity            | lifecycle |
|--------|-------------------|-----------|
| `f`    | file              | session-lifetime; kept across reparenting |
| `c`    | cluster           | until removed |
| `a`    | album (incl. NAT) | until removed |
| `t`    | track             | with its album |
| `m`    | match candidate   | transient (until next lookup of target) |
| `k`    | collection        | until the collections are loaded again and it is gone from them |
| `v`    | release version   | transient (until the versions of the album are listed again) |

Notes:

- `f*` is the UNCLUSTERED bucket only; files matched into albums/clusters are reached via their parent (`c1.f*`,
  `a1.f*`).
- A file keeps its handle for its whole session lifetime regardless of parent.
- A removed object's handle stops resolving.

A **selector** turns a reference into a set of entities. It is made of single handles (`a1`), type wildcards (`a*`),
ranges (`f1-12`, `a1-3`, also in a path: `c1.f1-5`), the universal `*` (all top-level objects: `f* ∪ c* ∪ a*`,
as in the GUI panes, not tracks), paths (below), and comma unions of those.

A union may be written with spaces and arrive as several command-line tokens (`ls a1, c2` or `ls a1 c2`).

A range selects the objects that exist among its numbers, in order (handles are never reused, so a removed object leaves
a hole), and is unresolved if there are none; a reversed range (`a3-1`), one that starts at 0,
one that mixes kinds (`a1-c3`) and one of more than 10000 numbers are errors.

Exclusion and sticky bare ordinals are rejected with a clear error until they are implemented (see the Roadmap in
[CommandEngine.md](CommandEngine.md#full-selector-grammar)).

A token that matches no live object is reported as unresolved, never silently dropped.

### Handles and paths

Every entity keeps a plain, stable handle (`f7`, `c1`, `a1`, `t12`, `m3`): its identity,
which follows it as it moves (a file keeps its handle from the unclustered bucket to a cluster to a track) and which a
result always reports.

A **path** is a second way to reach the same entities: segments separated by `.`, each selecting children of the
previous one.

A path is a *position*, looked up when the command runs, so it is convenient to type and to scope (`a1.d2`) but does not
follow an entity around. Scripts that keep a reference across several commands should keep the handle.

| segment | under | selects |
|---|---|---|
| `u` | (start of a path) | the files that are in no cluster |
| `d<n>` | album | disc `n` of the release |
| `t<n>` | album, disc | track `n` (on that disc) |
| `f<n>` | album, disc, track, cluster | the `n`th file (`f*`: all of them) |
| `u` | album | the album's unmatched files |
| `m<n>` | cluster, file | the `n`th lookup candidate |
| `v<n>` | album | the `n`th version listed by `album versions` |

Examples: `a1.d2.t3`, `a1.d2` (the tracks of disc 2), `a1.t3.f1`, `a1.f*` (every file of the album, matched or not),
`a1.u`, `c1.f*`, `c1.m2`, `a1.v3`, `u.f*`.

- `*` and numbers work in any segment (`a*.t1`, `a1.d*.t1`).
- Discs and tracks of a release use the numbers MusicBrainz gives them (the `discnumber` and `tracknumber` tags),
  not list positions, so `a1.d2.t3` keeps its meaning when the album is reloaded.
  Other numbers (files, candidates) are positions in the order a listing shows.
- A release with one disc may leave the disc out (`a1.t3` is `a1.d1.t3`).
  With several discs the disc must be named: a selector that would otherwise guess (and, say, remove the wrong disc's
  track) is an error that lists the discs.
- Non-album tracks have no disc or track numbers: they are numbered by position and have no discs.
- Picard has no disc object, and the unclustered bucket is not a handle-able entity.
  A path ending at either stands for what it contains (a disc: its tracks; a bucket: its files),
  so results only ever hold entities that have a plain handle.
- A numbered step that finds nothing is reported as unresolved (`a1.t9`), a wildcard that matches nothing is an empty
  result, and a segment that makes no sense under its parent (`f1.t1`) is an error.
- At the top level `d` is reserved for a disc ID / TOC, which is not implemented yet.
  Under an album it means a disc of the release.

The console shows the path next to the handle (`t7  a1.d2.t3  listed ...`) and tab-completes it:
`ls a1.<TAB>` offers the segments that can follow `a1`, and so on down the path.
