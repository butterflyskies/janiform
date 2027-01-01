<!-- design-meta: status=proposed; last-updated=2027-01-01; phase=architecture -->
# ADR-0030: Workspaces, members and invitations

## Status

Proposed for [#341](https://forgejo.svc.echoes/lacuna/janiform/issues/341).
The first step of the build order is built, behind the feature `workspaces`: the
store trait, its memory store, its contract suite and the model (`src/workspaces.rs`,
[#356](https://forgejo.svc.echoes/lacuna/janiform/issues/356)). So is the second,
the SQLite store (`src/sqlite/workspaces.rs`) and the Postgres store
(`src/postgres/workspaces.rs`), both for
[#361](https://forgejo.svc.echoes/lacuna/janiform/issues/361). Nothing else here is, and every
other name in the code is provisional. Each choice
still open is marked **Decision for review** and carries a recommendation. The
maintainer has answered the four that were theirs: see "What the maintainer
decided". The last answer added D138 to D140.

## Context

**A workspace is a group of people and the things that belong to them, inside
one app.** Alice signs in once. She edits the book club's notes and only reads
the choir's. Inviting Bob to the choir shows him nothing of the book club. Other
products call this a team, an organization or a tenant.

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

**Decided:** yes, in a new host-supplied store trait, `WorkspaceStore`, with
memory, SQLite and Postgres implementations. The trait is public, so an app can
bring its own store. **Its contract suite is public too,** as every store's is
today (`pending_store_contract`, for one), so that whoever writes one can run the
tests ours must pass.

It keeps:

- **a workspace:** an id, an address name, a title;
- **a member:** a workspace, a person (issuer and subject), their roles, and a
  label;
- **a rule:** a workspace, an attribute and a value, and the roles it gives to
  everyone who matches (D138);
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
| It turns on an attribute that can't be read, and janiform knows this person belongs here (D139) | 503, which says so |
| The same, and it doesn't know that | the same 404 as a stranger |

The two 404s match so that a stranger can't find out which workspaces exist by
asking.

**In a tool call these are the tool's own errors, not HTTP answers.** To an MCP
client a 404 can mean that its session is over, so it would start again and be
refused again. "Not yours" and "no such workspace" are one error there too. A
member who may not edit is told so, and never with `insufficient_scope`, which
would send the client to ask for a bigger token. No token makes Bob an editor.

**Decided: `Edit`, not `Editor`.** The first sketch of this ([#341,
comment
52783](https://forgejo.svc.echoes/lacuna/janiform/issues/341#issuecomment-52783))
had `As<Editor>`. A function names what it does, and the policies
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
read once, in one consistent read. A workspace that a rule opened is here only
once the person has said yes to it (D138). The rest are left out before anything
is opened, so one of them can't fail the search or have its name in the answer.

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

**The members and the rules are read from the store on every request.** They are
never kept in the session or in a token. A request that starts after a change
has returned is decided on the change, on any instance. A person's attributes
come from somewhere else and can be a little old: D139 and D140 say how old.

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
| Bob could edit only through Engineering, and the source says he has left it | 403, or 404 if it was his only way in | still in the editor |
| He has left it, and the source still says he hasn't | It works, while that answer is fresh enough and isn't behind a revision an event has named (D140) | saved |
| Bob can edit only through Engineering, and his team can't be checked | If he is named or has said yes, 503: "We couldn't check your team. Your draft is still here." If he only ever opened the address, 404 (D139) | still in the editor |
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
and a new one replaces it. Removing someone ends the offer waiting for them in
the same step, so that being removed stands until someone who can manage invites
them again. A link can't be ended that way, since the store doesn't know whom it
was sent to; blocking them keeps them out. One offer each doesn't limit someone who makes many workspaces,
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
  two admins who remove each other at the same moment leave nobody. It counts
  people who are named, not blocked, and given `Manage` themselves. An agent
  doesn't count, since it can't manage with a token. Blocking someone is checked
  in the same way, so two admins can't block each other at once.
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

**"When" is the time the change was judged.** Each call is one atomic read, check
and write. A change is judged at one time on the store's clock, and that is the
time its history row has. It may become visible to other calls a little later. A
call that leaves something out because it has ended does not miss a change to the
same workspace that used it before its end. So once an invitation is shown as over,
either Bob has used it by then or he never will.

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

**Decided:** in this crate, behind a feature, `workspaces`, off by default.
**Compiling it doesn't turn it on,** since another dependency can enable a
feature. An app that never asks for workspaces starts on its existing database
and behaves as before, once that database has this janiform's schema version. On
SQLite that takes one `migrate` (ADR-0021 D91), and the version is the same with
the feature and without it. An app that already has users can add workspaces later on
the same database, and what was private stays private, at the address it had.

It needs janiform's SQL stores and their schema
versions, and a second crate would have to reach into both. If it turns out to
belong in a layer above janiform, the store trait and `In<…>` are the parts that
would move, and the pages would go with them.

### D138. A workspace is open to named people, and to anyone who matches a rule

**Decided:** both, in the first version. Alice can say:

| Who | May | |
|---|---|---|
| Bob | read | a member, named (D127) |
| anyone whose `team` is `Engineering` | edit | a rule |

**A person's roles in a workspace are all the roles that match them, together.**
In Engineering, Bob edits. When he leaves it, he goes back to reading. The
members page shows both ways he got in. Before Alice removes one, it says what is
left: "Bob will still be an editor through Engineering."

**A rule is data, not a policy in Cedar.** It says that one attribute equals a
value, or is a set that holds it, and gives roles. What those roles may do is
still for the app's policies (D129). Alice picks from a list, and never writes
code that decides for others.

**Decided, in the store's contract: a rule can't give `Manage`.**
`WorkspaceStore::set_rule` refuses such a rule with `RuleSet::GivesManage`, and
the case `workspace_rule_never_gives_manage` holds every store to it
([#356](https://forgejo.svc.echoes/lacuna/janiform/issues/356)). Whoever manages
is named. An invitation is worth no more than the person
who made it (D133), and that is checked when Bob accepts, in the same step that
adds him. If Alice could manage only through her team, that step would need the
directory's answer about Alice, who may be offline. Named managers keep the
check inside one store. It also means that a change in the directory can't
leave a workspace with nobody to run it.

**The app declares which attributes a rule may use.** With none declared there
are no rules, and an app without a directory sees nothing new. The list matters
for privacy too: whoever can write a rule can see whether it let someone in, so
a rule on `salary_band` would tell Alice about Bob's pay.

**Someone can be kept out.** Alice wants Bob out of the choir, and he is still
in Engineering. Removing him as a member would do nothing. She can block him: he
gets the stranger's 404 there, even if he is also a named member, and it
survives the next change to his team. The members page shows him as blocked.
Engineering's other workspaces are not touched. A block is lifted only by
someone who can manage. Opening an invitation doesn't lift it, since Bob could
open one meant for Carol.

**Matching a rule lets you in. It doesn't put the workspace in your searches.** An
offer waits for a yes because Mallory's notes could otherwise turn up in Alice's
search, and her assistant could take them as instructions (D133). A rule would
bring that back: Mallory makes a workspace open to all of Engineering. So:

- Alice can open that workspace by its address.
- `Everywhere<Read>` leaves it out until she says yes to it once, in a browser,
  as with an offer. It waits in the same list as her offers.
- **Her yes is about her searches, and gives no access.** When nothing lets her
  in any more, the search stops finding it.
- She can take a workspace out of her searches and still open it.
- **After a loss of access that janiform saw, she is asked again.** Only an
  answer that says she has left is a loss. A directory that was down, or an
  answer that got too old, is not. If she left and came back between two checks,
  janiform can't know, and doesn't ask.

A member who joined by an invitation or an offer has already said yes.

### D139. Where a person's attributes come from, and how old they may be

A `Principal` holds a subject, an issuer and a session, and nothing else. That
stays. **Decided:** janiform asks the app, through a trait.

```rust
trait AttributeSource {
    async fn attributes(&self, who: &Principal) -> Result<Map<Name, Fact>>;
}

struct Fact {
    value: Option<Value>,          // text, true or false, or a set of text;
                                   // None: the source says there is none
    confirmed_at: SystemTime,      // when the source last knew this to be so
    revision: Option<u64>,         // the source's own number, if it has one
}
```

**Each fact has its own time,** since a team can come from a directory and a
suspension from the app's database. A fact that is left out was not read. That
is not the same as a source saying there is none.

**`confirmed_at` is when the source confirmed it, not when the app read it.** An
app that kept Monday's sign-in claims, and hands them over again on Friday, says
Monday. Otherwise every read looks fresh and no limit is ever reached. Two clocks
can differ a little. A time more than a minute ahead of janiform's is refused,
and the fact counts as not read.

**Janiform keeps the answer in memory, and the app sets how long.** The values are
never written to janiform's database, so it doesn't become a copy of the
directory. They are fetched only for a decision that needs them.

**A policy can ask for something fresher than the app's default.** Bob's team can
be an hour old for reading. Whether he is suspended can't be.

```cedar
@max_age("1m")
forbid (principal, action, resource is Janiform::Workspace)
when { context.caller.suspended };
```

**Decision for review: an annotation on the policy.** Recommended, because the
limit then sits beside the rule it protects and changes with it. A fact older
than a policy's limit counts, for that policy, as not read. The limits and the
decision come from one snapshot of the policies. Roles declared in Rust take the
same limit in the declaration.

**A typo must not become "no limit".** Cedar accepts any annotation, so
`@max_age("typo")`, a bare `@max_age` and `@max_gae("1m")` all pass its strict
validation. In a policy about a workspace, janiform refuses a limit it can't
read, and any annotation whose name it doesn't know. An app declares the names of
its own. Other policies are left as they are, since a set that was accepted once
has to stay acceptable (ADR-0007).

**The limit follows a role back to its attribute.** A policy that reads `roles`
depends on each attribute that could give one, whether or not it gave it last
time. A rule gives `frozen` to anyone suspended, and a policy forbids `frozen`
with a limit of one minute. "Not suspended", from two minutes ago, is too old to
say that Bob isn't frozen.

**When an attribute can't be read, or is too old and can't be read again, an
answer stands only if it would be the same whatever that attribute turned out to
be.**

- **A way in that doesn't need it still works.** Bob is named as a reader. His
  team can only add to that, so he reads.
- **A refusal that might apply is not ignored.** "Unless he is suspended" can't be
  answered yes while that is unknown, even for someone who is named. The same
  holds when a policy refuses a role, and the role would come from the attribute.
  Yesterday's answer didn't give him that role, but today's might.
- **Leaving the attribute out would not do.** A policy written with `has` would
  find nothing, and let him in.

**This has two parts, and Cedar can see only one of them.**

- **The rules are ours.** If a rule gives a role from an attribute that wasn't
  read, Cedar has to be told that the role is possible. It must not be handed the
  roles that could be worked out, as if they were all. Calling the whole set
  unknown is safe, and would also refuse Bob the reading he was given by name. The
  roles that might be added are few and known, so janiform can ask once for each
  set there could be, and answer only if every answer is the same. A role that he
  has anyway, by name or by another rule, isn't in doubt. The number of sets
  doubles with each role that is, so past four roles (16 sets) it doesn't try,
  and refuses.
- **An attribute that a policy reads itself** can have any value, so it can't be
  tried that way. Cedar's `partial-eval` feature takes an unknown and says whether
  the decision depends on it. It is marked experimental, and nobody has run it
  here. **The build tries it first.** If it won't do, janiform works out from the
  policies what each action reads, and refuses whenever something is missing.
  That is safe and refuses more often. One attribute it overlooked would let
  someone in, so it needs a test for every way a policy can read one.

**What Bob is told depends on whether janiform already knows that he belongs:**
he is named, or he has said yes to this workspace (D138), and he isn't blocked.

- **It does:** 503, "We couldn't check your team." Not 403 or 404, which would tell
  him that Alice had removed him.
- **It doesn't:** the same 404 as for an address that was never used, whatever the
  reason. A different answer would show him which addresses are real. Someone who
  came in by a rule and never said yes gets this too, and may think that they were
  removed. That is the price.

### D140. How a change of attributes arrives

**Decided: by an event when there is one, and by the age limit when there isn't.**

```rust
let event = Some(Event { source: "directory", id: "8f3c" });
janiform.attributes_changed(&who, Changed { names: &["team"], revision: Some(42), event }).await?;
janiform.attributes_changed_for_everyone(None).await?;   // a team was renamed
```

The app calls this when its directory tells it something. **The event only says
"ask again".** It carries no attributes, so a forged one can't give anyone
anything. It can still do harm. While the directory is down, it takes away a good
answer that can't be replaced, and one with a revision far ahead would refuse
every answer until the source got there. So whoever receives events from outside
verifies them, and passes on who sent the event and its id (`jti` in a signed
event).

**The store keeps a receipt for each event it has acted on, and for whom.** The
receipt is written in the same step as the change. A call that failed therefore
leaves none, and trying it again works. Its key is the source, the id, and the
target: one person, or everyone. When that receipt is already held, the call
changes nothing and succeeds.

- **The source is in the key** because two sources can both send "42".
- **The target is in the key** because one event can be about several people. An
  event about Alice and Bob is two calls with one id. If only Alice's went in, the
  app tries both again: hers is a repeat, and Bob's is acted on. An event can also
  move Bob's generation and then everyone's.
- **One id for two different events about one person still loses the second.** The
  store can't tell it from a repeat, so an app passes on the source's own id and
  doesn't make one up from less.
- **An event that names a revision needs no receipt.** It only raises a floor
  (below), and raising it twice does what raising it once did.

Each receipt is held for seven days on the store's clock, whatever comes after
it. After that, a repeated event is treated as a new one, and while the source is
down it can again take away a good answer. An event given with no id is acted on
every time.

**Two numbers, which answer two questions:**

| | Whose | What it settles |
|---|---|---|
| **Cache generation** | janiform's, one for each person and one for everyone, in the shared store | Whether this copy of the app holds an answer from before the change |
| **Directory revision** | the source's, if it has one | Whether the directory server that was asked has caught up with the change |

- **A generation, not a "stale" mark.** The app runs as two copies, and both hold
  generation 7. The event makes it 8. The first copy asks again and is up to
  date. With a mark, it would now clear it, and the second would trust its old
  answer. With a number, the second sees that its own 7 isn't 8. The number is
  read with the members and rules, so it costs no extra read.
- **A lookup belongs to the generation it started under.** Both generations are
  read again when it finishes, and so is the floor described next. If either
  generation has moved, or a fact is below its floor, the answer isn't used or
  kept. The event may have reached the other copy while this one was waiting, so
  only the shared store can tell. This is one more read, and only after a lookup.
- **An event that names revision 42 sets the least that will do.** It raises that
  floor in the shared store, and leaves the generation alone. An answer from
  revision 41 is below it, though it arrived a moment ago, and so is one that
  gives no revision. An event at 42 that comes twice, or late, does nothing to an
  answer already at 43.
- **Without a revision, janiform can say that it asked again, and not that the
  directory had caught up.** An answer from a server that is behind is used until
  its age limit.

If the store can't be written, the call fails, and the app should try again. If
the event never comes, the age limit still holds.

**Standards.** The OpenID Shared Signals Framework carries signed events between
such systems, and CAEP 1.0 has one for this, `token-claims-change` (section 3.2).
It carries the new values. Janiform would use it only to ask again. Receiving
these events is not in the first version. An app that gets them calls the method
above.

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
| When a removal takes effect ([pali#394](https://forgejo.svc.echoes/lacuna/pali/issues/394)) | D132, D140 | The membership part. Pali's caches are pali's |
| An MCP session belongs to its person | In review ([pali#414](https://forgejo.svc.echoes/lacuna/pali/pulls/414)). It holds no workspace, so it needn't belong to one | Good |
| Members who come from the company's groups | A rule on an attribute (D138), and the app's `AttributeSource` (D139) | Good. Pali has to write the source for its provider |
| A bot that acts for a person | ADR-0029 | Separate |
| No pages of its own | Mount janiform's, or write its own, or add members itself as the host (D136) | Pali's choice |

**Two things pali showed us.** `Everywhere<Read>` exists because of pali: the
notes app would never have asked for it. And a company with 200 people will not
send 200 links, which is what rules are for (D138).

Reviewing this for pali also moved a tool call's workspace out of the address
(D128), and added moving, search feedback and members that are agents.

## What the maintainer decided

1. **Janiform keeps the members (D127),** and others can bring their own store.
2. **`In<Edit>`, not `As<Editor>` (D129).** A change of policy shouldn't need a
   change of code.
3. **In this crate (D137),** behind a feature.
4. **Named people and rules on attributes, both in the first version (D138).**
   This record had recommended invitations alone. Attributes come from the app,
   through a cache with a default age, a policy can ask for something fresher,
   and events drive the updates (D139, D140).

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
  or an offer accepted while its maker is removed; an offer accepted by a member
  who is being removed; a name taken twice; one person using two invitations; a
  yes to a workspace while its giver is removed; one event delivered twice.
- Two offers wait under the same title, and the maker of the first is removed.
  Accepting the first adds nobody, and the other still works. A second offer to
  the same person from one workspace leaves one waiting, and offers to two people
  leave two.
- A small model of members and invitations checks every order of those calls, as
  the pending store's does (ADR-0024).

**Rules and attributes (D138 to D140):**

- Bob is a named reader and an editor through Engineering. He leaves Engineering
  with the editor open. His next Save is refused, he can still read, and his
  draft is still there.
- Alice blocks Bob. The next day his team is read again and he is still in
  Engineering. He is still out of this workspace, and can still edit in
  Engineering's other one. He opens an invitation meant for someone else, and is
  still out.
- Mallory makes a workspace open to Engineering. Alice's search shows nothing of
  it until she opens it and says yes. After her team is read again it is still in
  her search. Then she leaves Engineering, and the same search doesn't find it.
- She takes a workspace out of her searches while still in Engineering. After her
  team is read again, her bookmark opens it and her search leaves it out.
- The directory goes down and comes back. She isn't asked again.
- The limit is five minutes, and the source returns the original sign-in claims
  every time. Bob saves every minute, and the first Save past the limit is
  refused, though he was never idle. The source confirms the same team, and Save
  works.
- The directory is down. Bob, named, reads. With a policy that forbids anyone
  suspended, he is refused, with 503. A policy that tests `has` first gives the
  same answer. So does one that forbids `frozen`, where a rule gives `frozen` to
  anyone suspended, though his last known roles never held it.
- The directory is down. Bob gets 503 at a workspace he has said yes to. These get
  one 404, byte for byte, and one error in a tool call: a workspace whose rule he
  might match, one with no rules, one he is blocked from, one that was deleted,
  and an address never used. It holds when their policies have different limits.
- Two admins block each other at the same moment. One of them still manages. The
  same with an agent as the only other manager.
- Alice invites Bob and is then blocked. Bob accepts. Nobody is added, and the
  invitation isn't spent.
- A workspace that Alice can open and hasn't said yes to has a store that fails.
  Her search doesn't open it, doesn't name it and doesn't report an error.
- A lookup starts on one copy, an event without a revision arrives at the other,
  the lookup finishes. Its answer isn't used and isn't kept.
- The same with an event that names revision 42, when the floor was 40. An answer
  from 41, or with no revision, isn't used or kept. A fresh one from 43 is.
- Two copies of the app hold an answer. The event reaches the first, which asks
  again. The second refuses to use its own.
- Bob, only ever in Engineering, opened the address and never said yes. His team
  can't be checked, and his Save gets the usual 404. The draft is still there.
- Startup fails for each of `@max_age("typo")`, a bare `@max_age` and
  `@max_gae("1m")` in a policy about a workspace.
- Bob, named as a reader, was not suspended two minutes ago. The source is down,
  the default is one hour, and the policy that forbids `frozen` allows one minute.
  He gets 503.
- If the only role in doubt is `editor`, he reads. If he is also named as an
  editor, he edits.
- Two copies hold answers at revisions 43 and 41. The first notice of 42 arrives
  while the source is down. The first copy goes on using its answer, and the
  second doesn't.
- The store fails when an event arrives. The app sends the same event again, and
  the old answer is no longer used.
- Events A, B and A again come from one source, and the generation moves twice.
  The same id from two sources moves it twice. Once a receipt is more than seven
  days old, its event moves the generation again.
- One event is about Alice and Bob, and the store fails after Alice's call. The
  app sends both again. Each generation has moved once.
- One event moves Bob's generation and then everyone's, and another moves
  everyone's and then Bob's. All four move.
- An event names revision 42. An answer from 41 isn't used, nor is one without a
  revision. One from 43 is. The directory goes down, the event is sent again, and
  his Save still works.

**The contract suite can be called from outside.** A small crate that depends only
on the packaged janiform runs the suite on a store of its own. The store first
checks Alice's right to invite only when she sends the invitation, and the suite
must fail. Corrected, it must pass. The first run also catches a suite in which
no test ran.

**A change of policy needs no change of code.** Bob is a contractor with a draft
open. Alice lets contractors edit, and his next Save works, in the same running
app and the same session. A contractor who joins after that can edit on her first
visit. A plain reader still can't.

**The last test isn't automatic.** Take the small notes app, add "invite Bob",
and read the diff. How much did its author have to learn, and how much of the
app did they have to take apart?

## Build order

One pull request each:

1. The store trait, with members, rules, blocks and generations, the memory
   store, the public contract suite and the model.
2. SQLite, then Postgres.
3. `In<…>`, the address, the reference in a tool call, the roles and the answers
   in D129. One pali tool is tried on it before any page is built.
4. The views, the isolation contract, and two workspaces in the notes
   example.
5. `AttributeSource`, the cache and its limits, then the events (D139, D140).
6. The way back from sign-in, then invitations and the acts, with the history.
7. The pages.
8. `Everywhere<…>`, and saying yes to a workspace that a rule opened, tried in
   pali before it is called finished.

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

- **Rules written in Cedar by whoever manages a workspace.** It could say
  anything. It would also let Alice write a policy that is wrong in a way she
  can't see, and every app would need an editor for it.
- **Attributes on `Principal`.** Every handler could read them, at whatever age
  they had, and nothing would say how old that was.
- **Attributes kept from sign-in only.** Less to build. Bob stays in Engineering
  until his session ends. An app that wants this can write an `AttributeSource`
  that returns them, and must choose how long to trust them.
- **The event carries the new attributes.** It saves a lookup. A forged event
  could then put someone in Engineering, and two that arrive in the wrong order
  would leave the older one standing.

## Consequences

- A sixth store trait, new tables, and a schema version on both SQL backends.
- One more store read on every request that uses `In<…>`, and sometimes a
  lookup in the app's directory. While the directory is down, people who get in
  only by a rule are refused once their answer is too old. So is everyone, if a
  policy forbids on an attribute for every action.
- Janiform starts to hold something about people that it didn't before: which
  workspaces they are in, and the labels others gave them. Export does not carry
  it. When a store's database holds a workspace, a deleted one included, an
  export is refused unless the caller asks to leave them out (ADR-0023, its
  Amendment). Carrying them in an export is not designed yet, and neither is a
  way for an app to forget a person.
- The line in `docs/design.md` that tenant membership is a host fact becomes
  "unless the host uses workspaces".
- The README promises none of this until it is built.
