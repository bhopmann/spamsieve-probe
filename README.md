# spamsieve-probe

A small prototype: it talks to [SpamSieve](https://c-command.com/spamsieve/) from Rust, over
Apple events and without a Swift helper. It scores one `.eml` file, or trains SpamSieve with it.

It was made to find out what an interface for local spam filters in a mail app needs
([nimbra-mail/desktop, discussion 1453](https://github.com/nimbra-mail/desktop/discussions/1453)).
It is not a finished library, and not affiliated with SpamSieve or C-Command Software.

## Use

You need macOS, SpamSieve and a recent Rust (edition 2024). Open SpamSieve first: the prototype
does not start it.

```sh
cargo build --release
./target/release/spamsieve-probe message.eml                 # score it
./target/release/spamsieve-probe --train spam message.eml    # teach SpamSieve it is spam
./target/release/spamsieve-probe --train good message.eml    # teach SpamSieve it is good
```

```text
score 99/100 (spam), 124519 bytes, 170 ms
```

A score of 50 or more counts as spam. `--dry-run` makes the event and sends nothing.

**`--train` changes what your SpamSieve has learnt.** Do not train it with the made-up messages in
`examples/`; they are for scoring. If you trained a message the wrong way, train it the other way.

macOS may ask whether the app you run this from may control SpamSieve. To change the answer, go to
System Settings > Privacy & Security > Automation.

## The interface

`src/spamsieve.rs` has all of it. Every event has the class `mtSS` and goes to
`com.c-command.SpamSieve`.

| Event | ID | Answer |
| --- | --- | --- |
| Score | `iSSc` | a number from 0 to 100 |
| Train as spam | `addS` | nothing, or an error |
| Train as good | `addG` | nothing, or an error |

- `Mess` is the full message source, attachments included, as bytes. It should be the same when a
  message is scored and when it is trained later.
- `rOrg` says which app asks, and which account and mailbox the message is in.
- `bAut` is false here, for a manual scoring: SpamSieve then does not train itself with the message.

## What came out so far

A handful of messages on one Mac with SpamSieve 3.3.3, so no benchmark:

- Scoring took 0.1 to 0.5 seconds, for messages of up to 125 KB.
- Training took longer, 0.7 and 1.8 seconds. An app should do it in the background.
- A message scored 99, was trained as good, and then scored 0.

Not tried: messages of several megabytes, many at once, and an app with the hardened runtime,
which needs the `com.apple.security.automation.apple-events` entitlement.

When SpamSieve does not answer within 10 seconds, an event is sent again, up to 5 times in all, as
the SDK does. Whether a training sent twice counts twice is not known.

## Where it would fit

This is the SpamSieve side only, so macOS only. In an app for several systems it would sit behind a
common interface, as one option next to a filter that works everywhere. What SpamSieve asks of
such an interface:

- The full message source, which a built-in filter may not need: load it only when asked for.
- The account and mailbox a message is in.
- A way to say "no score", for when SpamSieve is not running.
- Undo: the SDK has no call to take a training back, only training the other way.

## License

The interface follows C-Command Software's
[SpamSieveSDK](https://github.com/C-Command-Software/SpamSieveSDK), MIT:
[LICENSE-SpamSieveSDK](LICENSE-SpamSieveSDK).
