<!-- design-meta: status=proposed; last-updated=2026-12-30; phase=architecture -->
# ADR-0030: Workspaces, members and invitations

## Status

Proposed for [#341](https://forgejo.svc.echoes/lacuna/janiform/issues/341).
Nothing here is built, and every name in the code is provisional. Each choice
is marked **Decision for review** and carries a recommendation. Four of them
need the maintainer: see "Questions for the maintainer".

## Context

Someone built a notes app, and now other people want in. They want Alice to
invite Bob, Bob to read but not save, and Alice's book club to stay apart from
Alice's work.

Janiform can already say who is asking and answer whether a rule allows it.
Everything about teams is the app's own: who belongs, what they may do there,
how they got in, and which notes are whose. That is where the serious mistakes
are. The one we care about most:

> Alice belongs to two workspaces, an editor in one and a reader in the other,
> with both open in two tabs. Each has a note `#7`. She presses Save, the
> permission check is correct, and the text lands in the wrong `#7`.

A permission check cannot catch that. The check was right. The app then opened
the wrong notes.

### Two apps to design for

**The notes app** (`examples/notes`) has pages, one small store, and an author
who has an afternoon.

**[Pali](https://forgejo.svc.echoes/lacuna/pali)** is a memory server for people
and their assistants. It has no pages: every call is an MCP tool call. It keeps
memories in git repositories with search indexes beside them, and
[its own multitenancy epic](https://forgejo.svc.echoes/lacuna/pali/issues/376)
says what it needs. "What this gives pali", below, checks each piece against
that.

### What stays true

- `Principal` carries no tenant (`docs/design.md`). Nothing here changes that.
- Policies decide on facts (ADR-0007). This adds a source of facts that
  janiform keeps itself.
- An app that keeps its own teams goes on passing them as facts. All of this
  is opt-in.

## Decision

### D127. Janiform keeps workspaces, members and invitations

**Decision for review.** Recommended: yes, in a new host-supplied store trait,
`WorkspaceStore`, with memory, SQLite and Postgres implementations and one
contract suite, as the other stores have (ADR-0021 D90).

It keeps:

- **a workspace:** an id, an address name, a title;
- **a member:** a workspace, a person (issuer and subject), their roles, and a
  label;
- **an invitation:** a workspace, roles, a label, an expiry, who made it, and
  the SHA-256 of its secret, never the secret;
- **an offer** of a place to a named person or agent, until it is answered (D133);
- **a history** of changes to all of these (D135).

**It isn't a user directory.** Janiform holds no names or email addresses, only
an issuer and a subject, and a page listing subjects is no use to anyone. The
label is what the person inviting typed: "Bob". It is for reading, and nothing
decides on it.

The app's own data stays in the app's own database.

### D128. A page's workspace is in its address, and a tool call's is in the call

**Decision for review.** Recommended: for pages, the path, `/w/{name}/…`, and
nowhere else. Not the session, a cookie, a header, or a field in the form.

A session is shared by every tab. If it held "the current workspace", switching
in one tab would move where Save goes in the other. With the workspace in the
address, each tab is its own place.

**A tool call names its workspace itself,** and the server stays at one address,
such as `/mcp`:

- **Something that exists** is named by one reference that holds both parts,
  `{workspace, id}`. Search returns these and `edit` takes one as it is. There
  is no second place to name the workspace, so the two can't disagree.
- **Something new** needs a `destination`. It is required. It is not guessed
  when there is only one workspace to choose, and it is not remembered from the
  last call. Creating or moving something returns its new reference.

The reference is checked again each time it is used. It says which note, and
never that the caller may have it.

An address for each workspace doesn't suit an assistant. The address a client
connects to is the thing its token is for (RFC 8707), and the metadata has to
match it exactly (RFC 9728, section 3.3), so five
workspaces would be five sign-ins, a workspace made today couldn't be added
without a restart, and public metadata could show which names exist. It may be
worth having later, to hold an assistant to one workspace.

**A name is never given to a second workspace,** not after a rename and not
after a delete. Otherwise an editor left open on the old `work` saves into the
new one, by an address that is still perfectly valid. The first version has no
rename. A deleted workspace leaves its name and id behind as spent.

### D129. A handler asks for a place it may act in

```rust
async fn save(here: In<Edit>, note: NoteId, text: String) -> Result<()> {
    here.data::<Notes>().save(note, text).await
}
```

If the function runs, someone is signed in, they belong to the workspace the
request names (D128), and the policies allow `Edit` there. If any of that is
false, or could not be found out, it does not run.

| What is wrong | Answer |
|---|---|
| Nobody is signed in | 401, as a protected route answers today |
| No such workspace | 404 |
| A workspace this person isn't in | the same 404, byte for byte |
| A member, but the policies say no | 403 |
| The workspace store or the policies can't be read | 503 |

The two 404s match so that a stranger can't find out which workspaces exist by
asking.

**In a tool call these are the tool's own errors, not HTTP answers.** To an MCP
client a 404 can mean that its session is over, so it would start again and be
refused again. "Not yours" and "no such workspace" are one error there too. A
member who may not edit is told so, and never with `insufficient_scope`, which
would send the client to ask for a bigger token. No token makes Bob an editor.

**Decision for review: `Edit`, not `Editor`.** The first sketch of this ([#341,
comment
52783](https://forgejo.svc.echoes/lacuna/janiform/issues/341#issuecomment-52783))
had `As<Editor>`. Recommended: name what the function does, and let the policies
say who may. The sketch also promises that an app can bring its own rules later
and leave its functions alone. If the function names a role, the first new role
breaks that promise. Pali's stated requirement is rules on attributes and not
only on roles, which `As<Editor>` could not express.

**How it is decided.** It is one `check` (ADR-0007) on the resource
`Janiform::Workspace`, a type in the namespace janiform already reserves. Its
attribute `roles` holds the caller's roles there, and janiform fills it in from
the store. An app that writes no policy gets rules made from its declaration:

```rust
.workspaces(
    Roles::new()
        .role("reader", [Read])
        .role("editor", [Read, Edit])
        .role("admin", [Read, Edit, Manage]),
)
```

**Rules about one note** ("only its author may delete it") are a second check,
`here.check(action, resource, facts)`. It is the same `check`, with the
workspace and the caller's roles there already among the facts, so the app
can't supply another workspace's by mistake.

### D130. `here` opens only this workspace's data

This is the hard one, because the data isn't janiform's.

**Decision for review.** Recommended: the app says once how to open its data for
a workspace.

```rust
// One view of the data for each action, each opened for one workspace.
impl View<Read> for Notes { type Of = NotesToRead; … }   // list, get, search
impl View<Edit> for Notes { type Of = NotesToEdit; … }   // those, save, delete
impl View<Rate> for Notes { type Of = NotesToRate; … }   // mark_helpful
```

**The action decides the view a handler gets.** `In<Read>` gives `NotesToRead`,
which has no `save`, so a handler that asked only to read and then saves doesn't
compile. `Rate` is the app's own action: it writes, so it can't be asked for
everywhere at once (D131), but it isn't `Edit`, so a reader who may say "this
helped" is never handed `save`.

`NotesToEdit` might put `WHERE workspace = ?` in every query, open a file per
workspace, or open a git repository. After that, `here.data::<Notes>()` is the
only thing a handler needs, and there is no id to pass and so none to get wrong.

**What janiform guarantees**
- A view is opened with the workspace that was checked, and no other, and only
  after a check on the action it belongs to.
- Nothing on `here` takes a workspace, so a handler can't ask it for another.
- A `WorkspaceId` from a request comes only from a check that passed.

**What it cannot guarantee**
- That a view does what it says. A query in there with the `WHERE` left out reads
  everyone's notes, and an app can put a `save` on `NotesToRead`.
- That a handler goes through `here`. One that holds the database itself can
  do anything with it.

**So we ship the test, too.** `workspace_isolation_contract` takes the app's
views and a few functions (write, read, list, delete). It makes two
workspaces and puts a note with the same id in each, and after every write it
reads both. Then it deletes the `#7` in one and tries again. A store that looks
in its own workspace first and falls back to the bare number passes the first
half and fails the second. An app's author gets all of this by calling one
function. It proves what it runs: a query nobody handed it is not covered.

### D131. Reading across workspaces, writing to one

A search over "everything I can see" is in no one workspace. Pali's main call
is exactly that.

**Decision for review.** Recommended: a second thing a handler can ask for,
`Everywhere<Read>`. It holds one `here` for each workspace where the policies
allow the caller to `Read`, each opened to read, as in D130. The memberships are
read once, in one consistent read.

It can be asked for only with an action declared as a read. **A write always
names its one workspace,** in the address or in the call (D128). "Save to
wherever I can" is the wrong-`#7` bug as a feature.

- **Every result carries its reference** (D128). Search finds a `#7` at work and
  a `#7` in the book club. If the assistant then edits "`#7`", the bug is back,
  one call later.
- **If one workspace can't be opened, the rest still answer,** and the answer
  names the one that's missing. Left out in silence, it looks like "nothing
  found".
- **The app joins the results.** What the joined answer gives away (counts,
  ranking, "there were more") is the app's to get right, and the guide says so.

**Moving a note between workspaces takes two places,** `move(target,
destination)`, and a check that allows a write in each. Both are checked before
anything changes. Being allowed to write in both doesn't settle whether the note
may be shown to everyone who can read the second one. That is the app's to
decide, **before the first copy**, because a move that stops halfway has already
shown it. The app does the move, and says what happens if it stops there: the
note may be in both, and never in neither.

**A note about a search** ("this result helped") is a write about things in
several workspaces. It is split, and each part goes to the workspace its result
came from, under an action of its own, with its own view (D130), that readers can
be given.

### D132. When a change takes effect, and what happens to an open editor

**The membership is read from the store on every request.** It is never kept in
the session or in a token. A request that starts after a change has returned is
decided on the change, on any instance.

**A request already past its check may finish.** Bob's Save passes its check,
Alice removes Bob, and the save lands. The members are in janiform's store and
the notes in the app's, so no lock holds both. Checking again just before the
write makes the gap smaller and does not close it. We say so instead of
promising more. An app that can't live with it keeps its notes in the same
database, and a way to do both in one transaction is later work.

**Bob has the editor open, with words in it that aren't saved:**

| While it is open | Bob presses Save | The draft |
|---|---|---|
| Alice makes Bob an editor | It works. Bob doesn't sign in again | saved |
| Alice makes Bob a reader | 403 | still in the editor |
| Alice removes Bob | 404 | still in the editor |
| Alice removes Bob, then invites Bob back as an editor. Nobody edits meanwhile | 404 until Bob accepts, then it works | saved |
| The same, and Alice saves the note while Bob is out | 404 until Bob accepts, then the app's own answer for a stale draft: 412 in the notes app. Alice's text stands | still in the editor |
| The workspace is deleted | 404, for good | still in the editor |
| Someone else signs in, in another tab of Bob's browser | 409 | still in the editor |
| Someone else saves the note first | the app's own answer, 412 in the notes app | still in the editor |

"It works" means that the handler runs. Whether the draft is still current is
the app's own check, as it is today.

- **"Still in the editor" is the page's work.** The server can't see the draft.
  Janiform's part is that a refusal is an answer the page can read, and never a
  redirect that throws the page away. The notes example is to show the rest, with
  a test for every row. Today it has one workspace and no members.
- **Reading is a separate matter.** After Bob is removed, the page still shows
  what it had already loaded. Nothing can unread it.
- **The 409 row** is what the notes example does by hand today, with a header
  that says whose page this is. `In<…>` takes that over for writes that come
  with a session cookie. The marker stands for the issuer and the subject, since
  two providers can each have a "bob". It is looked at after the sign-in is
  verified, so an expired session is still 401, and before the workspace is. A
  write with none gets the same 409, even if the new person may edit too. It can
  only refuse a request, and never says who is asking. A caller with an access
  token has no page, and needs no marker. **A tool call that writes needs an
  access token:** one that comes with a session cookie has no page to name, and
  is refused.

### D133. An invitation is a secret link, used once

1. Alice picks "reader", types "Bob", and gets a link. It holds 32 random bytes.
2. Bob opens it and signs in. The page says which workspace, and as what.
3. Bob presses **Join**. Opening the link alone changes nothing, since chat apps
   open links to preview them.
4. In one atomic step the store spends the invitation and adds the member.

- **It lasts seven days,** can be withdrawn, and works once.
- **It is worth no more than the person who made it.** If Alice can no longer
  manage members when Bob presses Join, the invitation is dead.
- **It never changes a member.** Someone already in the workspace who opens it
  keeps the roles they have, and the invitation isn't spent.
- **Whoever has the link can use it.** Janiform has no verified address to hold
  it to. Alice sees who joined, and can remove them.
- **It needs a way back from sign-in, which janiform doesn't have yet.** Today
  everyone lands on one page after signing in (ADR-0005 left `return_to` for
  later), so Bob would sign in and lose his invitation. The way back is kept
  with the pending login, on the server, and only ever to a path janiform's own
  routes put there, never an address taken from the request. Opening
  `/w/work/notes/7` signed out needs the same thing.
- **The secret stays out of the records.** Audit records and the history name
  the invitation's id. Janiform's page asks browsers not to pass the address on.
  An app's own access log will hold it unless told not to.

**A place can be offered without a link.** An agent that is a member as itself
has no browser to press Join in. Someone who can manage members offers a place to
its issuer and subject. The same works for a person whose issuer and subject the
admin knows.

**An offer is not a membership until it is accepted.** Otherwise Mallory makes a
workspace, adds Alice without asking, and her assistant's next search of
"everything I can read" brings back Mallory's notes among her own. An assistant
may take those as instructions. So until Alice says
yes:

- a search finds nothing of it, and a direct read gets the same answer as for a
  workspace that doesn't exist;
- its name and any message stay out of search and wait in a separate list of
  offers, since the name could carry the instructions just as well.

**An offer follows the invitation's rules.** It lasts seven days, can be
withdrawn, and never changes someone who is already a member. The one it names
can decline it. It is worth no more than the person who made it: the store checks
that they can still manage members in the same step that spends the offer and
adds the member. A workspace has one offer waiting for the same person or agent,
and a new one replaces it. That doesn't limit someone who makes many workspaces,
which belongs with who may make one (D134).

**Accepting is a call of its own that names one offer.** It is never part of a
search or a sign-in. An agent that accepts whatever it is sent puts the hole
straight back, so the guide says that whoever runs the agent decides which
offers it takes. An offer is accepted by its id, not its name, which the sender
chose. The list gives who is offering and the workspace's id as data, and marks
the name and message as the sender's own words, so that an agent can treat them
as untrusted.

**A person accepts in a browser. Only an agent that is a member as itself accepts
with a token.** Alice's assistant carries Alice's token, so it could otherwise say
yes for her, right after reading Mallory's message.
Which of the two is asking comes from the token, never from the offer, since
Mallory wrote the offer:

- **Janiform's own tokens** settle it: a person's carries `jf_idp`, and a
  client's doesn't (ADR-0017).
- **A token from an outside server** is refused by default. RFC 9068 only says
  that a client's subject SHOULD identify the client (section 2.2), and warns
  that a client able to choose its own id could take a person's (section 5). An
  app may state that its provider keeps the two apart, and then a subject equal
  to the client's id is enough.

### D134. Someone can always manage a workspace

- **The role that manages members is declared,** as `Manage` is above. A
  declaration in which no role has it is refused at startup.
- **The last person who can manage can't be removed, can't leave and can't step
  down.** The store checks this in the same atomic step as the change. Otherwise
  two admins who remove each other at the same moment leave nobody.
- **An app's own policies can still lock everyone out,** by forbidding `Manage`.
  The app itself can always act, named as the host (ADR-0020 D86).
- **Members are managed by a signed-in person in a browser.** An access token
  can't do it in the first version, so an assistant can't invite its friends. An
  agent can accept an offer made to itself (D133), and nothing more.

**Decision for review: who may make a workspace.** Recommended: the app must
say, `anyone_signed_in()` or `only_the_app()`, with no default. If the provider
is Google, "anyone signed in" is anyone at all.

### D135. Each change is an act, and the history is kept with it

Every change here is an act on the handle, names its actor, and follows ADR-0020
D85: written first, in one step, then recorded.

**The history is in the workspace's own store,** written in the same step as the
change. An admin can read it: who was let in, by whom, and when.

**Refusals aren't in it.** The first sketch said they would be. A stranger can
cause as many refusals as they like, and each would be a write to the store.
They stay in the audit log, where they are today, and the history page says so.

### D136. Pages are separate from the rest

The switcher, the members page and the invitation page are a router that an app
may mount. Everything they do is a method on the handle, so an app can write its
own. An app with no pages still needs someone to invite, and people to join, in
a browser. It mounts these, or writes its own, or adds members itself, named as
the host (D134). They have the consent page's defences: the origin check, the
form token, no framing and no caching.

### D137. Where it lives

**Decision for review.** Recommended: in this crate, behind a feature,
`workspaces`, off by default. It needs janiform's SQL stores and their schema
versions, and a second crate would have to reach into both. If it turns out to
belong in a layer above janiform, the store trait and `In<…>` are the parts that
would move, and the pages would go with them.

## What this gives pali

| Pali needs | Here | Fit |
|---|---|---|
| A unit of access that isn't a topic ([pali#393](https://forgejo.svc.echoes/lacuna/pali/issues/393)) | A workspace. Scopes stay topics inside it, so refiling a memory never changes who can read it | Good |
| Each request sees and changes only what its person may | `In<…>` in the tool call | Good |
| `scope="all"` means all this person may read ([pali#385](https://forgejo.svc.echoes/lacuna/pali/issues/385)) | `Everywhere<Read>`, each result with its reference | Good for which stores to open. Merging and ranking stay pali's |
| One sign-in for an assistant, whatever it can reach | One address, and the workspace in the call (D128) | Good. **To be tried early** |
| Move a memory from a private place to a shared one ([pali#399](https://forgejo.svc.echoes/lacuna/pali/issues/399)) | `move(target, destination)` (D131) | The two checks. Whether the move may show it to new readers is pali's, before the first copy |
| Say whether a search helped ([pali#391](https://forgejo.svc.echoes/lacuna/pali/issues/391)) | Split by workspace (D131) | Good |
| An agent that is a member as itself | Offered a place, which it accepts (D133) | Good |
| Shared "global" memories have an owner and a policy (pali#385) | A workspace like any other | Good, with a migration |
| A denied read looks like "not found" ([pali#386](https://forgejo.svc.echoes/lacuna/pali/issues/386)) | The same 404 for a stranger | For whole workspaces. A memory hidden inside one is still pali's |
| A search index that doesn't leak between groups | A view can open one index per workspace | Pali's choice, and this makes it the easy one |
| When a removal takes effect ([pali#394](https://forgejo.svc.echoes/lacuna/pali/issues/394)) | D132 | The membership part. Pali's caches are pali's |
| An MCP session belongs to its person | In review ([pali#414](https://forgejo.svc.echoes/lacuna/pali/pulls/414)). It holds no workspace, so it needn't belong to one | Good |
| Members who come from the company's groups | Not here | **Missing** |
| A bot that acts for a person | ADR-0029 | Separate |
| No pages of its own | Mount janiform's, or write its own, or add members itself as the host (D136) | Pali's choice |

**Two things pali showed us.** `Everywhere<Read>` exists because of pali: the
notes app would never have asked for it. And groups from an identity provider
are the biggest gap. A company with 200 people will not send 200 links. The
store trait leaves room for it, since a member's roles could come from a group,
but it needs its own decision about groups that have gone stale.

Reviewing this for pali also moved a tool call's workspace out of the address
(D128), and added moving, search feedback and members that are agents.

## Questions for the maintainer

1. **Does janiform keep the members (D127)?** Recommended: yes. If it only reads
   them, as today, then invitations, the history and the pages can't be in the
   box.
2. **`In<Edit>` or `As<Editor>` (D129)?** Recommended: `In<Edit>`.
3. **Here, or in a layer above (D137)?** Recommended: here, behind a feature.
4. **Are company groups in the first version?** Recommended: no. Build
   invitations first, and decide groups before pali is used at a company.

## What proves it

**The first test,** through the notes app over HTTP, with one session and two
workspaces, each with a note `#7`:

- Alice edits in the first and is refused in the second. After each request the
  contents of both notes are read, and the refusal has changed neither.
- She is then given `Edit` in the second. With both open, she saves in the
  first, then the second, then the first again. Each save lands where its
  address says.
- The planted bugs each turn it red: the workspace taken from the session,
  a view handed the first workspace it saw, and the `WHERE` left out.

**The same bug through an assistant:**

- Alice can edit both. She searches, keeps the second result, searches again
  with the order reversed, and edits the one she kept. Only that one changes.
- She searches, loses access to one, and edits her old result from it. It is
  refused, and neither note changes.
- A move the app must refuse writes nothing at the destination.
- A move that is allowed, and keeps the note's own limits on who may read it,
  stops right after the copy is written. Before any retry or cleanup, Bob, who
  can read the destination but not this note, asks for the copy by its
  destination reference and by a search. The index has caught up by then, and a
  public note written with it holds the same unusual word. He finds the public
  note and only that, any total says 1, and the source is whole.
- She saves something new in a shared workspace, then saves again in the same
  session with no destination. It is refused, and the second note is nowhere.

**What must not compile,** each in its own example, so that one error can't hide
another, and beside one that does compile: `save` from `In<Read>`, `save` from
`Everywhere<Read>`, and `save` from a handler that may only mark a result.

**The rest:**

- Each row of the two tables in D129 and D132 is a test.
- `workspace_isolation_contract` is run on a store that is right, and on ones
  with the `WHERE` missing from the read, the write, the list and the delete,
  and on one that falls back to the bare id. It must fail on each of the five.
- Mallory offers Alice a place. Before Alice accepts, a search finds neither
  Mallory's notes nor the workspace's name, and reading a note by its exact
  reference gets the answer for a workspace that doesn't exist. Listing the offers
  changes neither.
- Alice's assistant, with Alice's token, tries to accept an offer made to her. It
  is refused and the offer still waits. She accepts it in her browser.
- An agent accepts its own offer with a client's token from janiform. The same
  from an outside server is refused, even when the subject is the client's id,
  until the app has said that its provider keeps the two apart.
- Two offers wait under the same name, and Alice accepts one by its id. The next
  search finds that workspace's note, and Mallory's offer is still waiting.
- Two people with the same subject from different issuers are two people, in the
  members and in the page's marker.
- A valid session with no marker gets the same 409 for a real workspace and for a
  made-up one, and the store is not asked about either.
- In a browser: someone else signs in, and Bob goes back to his tab. If the page
  has already noticed, his draft stays, Save is disabled, and nothing is sent.
- The store's contract suite runs on every backend, with two calls at once for:
  two people using one invitation; two admins removing each other; an invitation
  or an offer accepted while its maker is removed; a name taken twice.
- Two offers wait under the same title, and the maker of the first is removed.
  Accepting the first adds nobody, and the other still works. A second offer to
  the same person from one workspace leaves one waiting, and offers to two people
  leave two.
- A small model of members and invitations checks every order of those calls, as
  the pending store's does (ADR-0024).

**The last test isn't automatic.** Take the small notes app, add "invite Bob",
and read the diff. How much did its author have to learn, and how much of the
app did they have to take apart?

## Build order

One pull request each:

1. The store trait, the memory store, the contract suite and the model.
2. SQLite, then Postgres.
3. `In<…>`, the address, the reference in a tool call, the roles and the answers
   in D129. One pali tool is tried on it before any page is built.
4. The views, the isolation contract, and two workspaces in the notes
   example.
5. The way back from sign-in, then invitations and the acts, with the history.
6. The pages.
7. `Everywhere<…>`, tried in pali before it is called finished.

## Alternatives considered

- **The app keeps its own members, and we write a guide.** It is what we have.
  Every app would write the same tables and the same mistakes.
- **The workspace in the session.** One tab moves another (D128).
- **A page's workspace in a header or a form field.** Easy to leave out, and a
  page can hold a stale one without anyone seeing. The address is on the screen.
- **The workspace in the sign-in,** a token or session for each. Switching means
  signing in again, and removing someone waits for the token to run out.
- **An opaque id in the address, not a name.** It can't be reused, so D128's
  rule would come free. But `/w/7f3a…` tells Alice nothing about which tab is
  which, and telling them apart is the point.
- **403 for a workspace you aren't in.** More helpful, and it tells a stranger
  which workspaces exist.
- **The database keeps them apart** (Postgres row-level security). Stronger than
  a `WHERE`, and only on Postgres. An app can use it inside a view.
- **Invitations by email.** Janiform would have to send mail, and trust an
  address that the provider may not have checked.

## Consequences

- A sixth store trait, new tables, and a schema version on both SQL backends.
- One more store read on every request that uses `In<…>`.
- Janiform starts to hold something about people that it didn't before: which
  workspaces they are in, and the labels others gave them. Export (ADR-0023) has
  to cover it, and an app needs a way to forget a person. Neither is designed
  here.
- The line in `docs/design.md` that tenant membership is a host fact becomes
  "unless the host uses workspaces".
- The README promises none of this until it is built.
