# Accounts

What a person has on a computer, how they sign in, and what each choice
means. The crate is `iam-account`; the names in `code` are its items, and
`cargo doc -p iam-account --open` has the detail. The crate is pure: it
decides and the engine acts, so nothing here opens a connection.

## Three things a person can have

| | Local | Email account | Wallet account |
| --- | --- | --- | --- |
| What it is | No account. Keys made on the computer. | An Isonomic Account signed in to with an email address and a one-time code. | An Isonomic Account at the address of a wallet the person connected. |
| Sign-up | None | An email address | A wallet |
| Needs a network | Never | To sign in | To sign in |
| Held for the person by Isonomic | Nothing | The email login keeps the address and one key of the account | Nothing |
| A new computer gets in with | Nothing: there is no account to join | The email code, unless Strict sign-in is on | The recovery kit, or an approval from a computer already in |

**Local.** A computer makes its own identity on first run and can stay that
way for good. Nothing is registered anywhere and nothing goes on the chain.
The account page shows no chain line.

**Email account.** The person types an address and the code sent to it.
There is no password, and no passkey creates an account or signs in to
one. The email login then holds one key of the account, inside a secure
enclave. That key is what lets it sign a new computer in. The address
itself is never written into the account's key log or onto the chain.

**Wallet account.** The person connects a wallet they hold, and the account
lives at that wallet's address. The proof that the wallet is theirs is
checked on the computer, offline. Isonomic holds no key for it.

Signing in does not make a new identity. A local identity that signs in
either way keeps its ID and everything made under it; it only gains a way
in (`Account::sign_in_with_email`, `Account::connect_wallet`).

There are exactly two sign-in methods, email and a wallet, and an account
can have both:

- An email account can **link a wallet** as one more key. Its address does
  not change, and the wallet can be unlinked later.
- A wallet account can **add an email address**, so the account can be
  found from a new computer. It stays a wallet account: the email login
  holds no key for it, and the email code never lets a computer in. The
  address can be changed or removed. The wallet cannot be unlinked, since
  it is the account's address.

## Adding a new computer

A new computer gets into an account in one of three ways (`JoinWay`):

1. **The email code.** The email login checks the code and signs the
   computer in with the key it holds.
2. **The recovery kit.** The person types the 24 words on the new computer.
3. **An approval** signed by a computer already in the account.

Which of them an account accepts (`Account::admit`):

| Account | Email code | Recovery kit | Approval |
| --- | --- | --- | --- |
| Email account, Strict sign-in off | Yes | Yes | Yes |
| Email account, Strict sign-in on | No | Yes | Yes |
| Wallet account | No | Yes | Yes |

Whichever way is used, every computer already in the account shows
**"A new computer signed in to your account"** as soon as it reads the
change (`new_computers`, `NEW_COMPUTER_NOTICE`). When the email login
signed the computer in, it also sends an email saying so. A sign-in the
person did not make is therefore seen, and the recovery kit can undo it.

What the email login does with its key is narrow. A sign-in adds one
computer and hands the email login's place on to a fresh key, and it is
accepted only if it does nothing else: every other computer's standing and
the recovery kit's stay exactly as they were (`managed::admit_entry`). The
new computer comes in as a full member: it can later sign itself out or
approve another computer.

## Strict sign-in

A switch on an email account, **off by default** (`Account::set_strict`).

- **Off:** the email code alone signs a new computer in. Whoever can read
  the person's email can add a computer, and every other computer is told.
- **On:** the email code is not enough. The sign-in step says "This account
  asks for more than the email code", and the new computer needs the
  recovery kit or an approval from a computer already in the account.

A wallet account has no such switch, because it always works the strict
way. Turning the switch on or off is a step that needs the network, so it
waits while "Only this device" is on.

Strict sign-in also changes what signing out of the last computer means;
see "Signing out" below.

## The recovery kit comes first

Three kinds of holder have a key that can change an account
(`KeyHolder`): the person's computers, the email login, and the recovery
kit the person saved. They are not equals.

- **The recovery kit outranks the computers and the email login.** It can
  undo what either does: remove a computer, and take the email login's key
  out of the account altogether (`managed::remove_managed_entry`). The
  email login cannot stop that.
- **Nothing outranks the kit.** Only the kit can replace the kit. A stolen
  computer can add itself to the account; it cannot lock the kit out, so
  the kit can always remove it. The same holds for the email login's key.
- **A computer and the email login are equals.** The email login's key
  counts as one more device of the account, no more. Neither outranks the
  other, and neither can reach the kit's standing.
- **The kit works under every rule.** It lets a new computer in whether
  Strict sign-in is on or off, and for a wallet account.

So the kit is the last word on who is in the account, which is why the
person is asked to save it and why Isonomic never holds it.

One limit: when two histories of the same account are found, the person is
shown the fork and decides. The kit does not win that automatically, since
an old, stolen kit could then rewrite the account's history.

## Only this device

A switch on each computer, **off by default** (`Reach`). While it is on,
the account reaches nothing outside the computer: it reads nothing from the
chain and does not contact the email login. Everything already on the
computer keeps working.

| While it is on | What happens (`Reach::gate`) |
| --- | --- |
| Background checks of the account on the chain | Paused quietly. The account page reads "Checking paused" and the last answer stays as it was. |
| Signing in with email or connecting a wallet | The person is asked to turn the switch off first. |
| Signing out | The same. |
| Linking or unlinking a wallet | The same. |
| Adding, changing or removing the email address | The same. |
| Turning Strict sign-in on or off | The same. |
| Closing the account | The same. |

Nothing is sent until the person turns the switch off; no step is queued to
go out behind their back. Signing out waits too, although the change itself
is written on the computer and needs no network: signing out also tells the
email login and the account's other computers.

## Signing out

Signing out removes this computer from the account, and the computer goes
back to a local identity of its own (`sign_out_entry`). Before the button
is shown, the account works out whether the person could get back in
(`Account::sign_out_guard`):

| Situation | What the person sees |
| --- | --- |
| Another computer stays in the account, or the kit is saved | Signing out goes ahead. |
| Last computer, no kit, wallet account | A warning: the wallet brings the account back. |
| Last computer, no kit, email account with Strict sign-in off | A warning: signing in by email brings the account back. |
| Last computer, no kit, email account with Strict sign-in on | The kit is to be saved first. Nothing else would bring the account back. |

## The chain line

An account's page has one line about the chain (`ChainStatus`). A local
identity has none.

| Line | Meaning |
| --- | --- |
| Not on the chain yet | The account works on its computers and goes on the chain at its first online operation. Every account reads this until the network is live. It is an ordinary state, shown in grey. |
| On the chain | The chain holds the account's keys as this computer does. |
| Checking | The chain is being read, or newer changes are being fetched from another computer. |
| Checking paused | "Only this device" is on. |
| Fork found | The chain names a history of the account's keys that this computer's does not lead to. The only state that needs a banner; nothing switches on its own. |

## Not built yet

- The account's address on the chain and the operations that create it.
- Taking an email account out of the managed email login.
- The export file.
