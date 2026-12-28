//! SpamSieve's Apple events interface, after its Swift SDK (MIT licensed):
//! https://github.com/C-Command-Software/SpamSieveSDK

use objc2::rc::Retained;
use objc2_foundation::{
    NSAppleEventDescriptor as Descriptor, NSAppleEventSendOptions, NSData, NSError, NSString,
};

pub const BUNDLE_ID: &str = "com.c-command.SpamSieve";
/// The SDK version whose interface this follows, which SpamSieve is told.
const SDK_VERSION: &str = "1.0.7";
/// SpamSieve counts a message with this score or more as spam.
pub const SPAM_FROM: u8 = 50;

const SEND_TIMEOUT: f64 = 10.;
const TRIES: u32 = 5;

const EVENT_CLASS: u32 = code(b"mtSS");
const SCORE: u32 = code(b"iSSc");
const TRAIN_SPAM: u32 = code(b"addS");
const TRAIN_GOOD: u32 = code(b"addG");
const MESSAGE: u32 = code(b"Mess");
const ORIGIN: u32 = code(b"rOrg");
const AUTOMATIC: u32 = code(b"bAut");

const TYPE_CHAR: u32 = code(b"TEXT");
const DIRECT_OBJECT: u32 = code(b"----");
const ERROR_NUMBER: u32 = code(b"errn");
const ERROR_TEXT: u32 = code(b"errs");
const AUTO_RETURN_ID: i16 = -1;
const ANY_TRANSACTION: i32 = 0;

const TIMED_OUT: isize = -1712;
const NOT_PERMITTED: isize = -1743;
const NOT_RUNNING: isize = -600;

const fn code(name: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*name)
}

/// Where a message is, for SpamSieve's log.
pub struct Origin<'a> {
    pub context: &'a str,
    pub account: &'a str,
    pub mailbox: &'a str,
}

/// What the user says a message is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Category {
    Spam,
    Good,
}

#[derive(Debug, PartialEq)]
pub enum Error {
    /// The event could not be made from the message.
    Event,
    NotRunning,
    NotPermitted,
    TimedOut,
    Failed(isize, String),
    /// The answer holds no score from 0 to 100.
    NoScore,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Event => write!(f, "could not make an Apple event from the message"),
            Error::NotRunning => write!(f, "SpamSieve is not running: open it and try again"),
            Error::NotPermitted => write!(
                f,
                "macOS does not let this program control SpamSieve: allow it for the app you \
                 run this from in System Settings > Privacy & Security > Automation"
            ),
            Error::TimedOut => write!(f, "SpamSieve did not answer after {TRIES} tries"),
            Error::Failed(number, text) => write!(f, "Apple event failed ({number}): {text}"),
            Error::NoScore => write!(f, "SpamSieve's answer holds no score from 0 to 100"),
        }
    }
}

impl Error {
    fn of(number: isize, text: String) -> Self {
        match number {
            TIMED_OUT => Error::TimedOut,
            NOT_PERMITTED => Error::NotPermitted,
            NOT_RUNNING => Error::NotRunning,
            _ => Error::Failed(number, text),
        }
    }
}

/// The event that asks for `raw`'s score. Always a manual scoring: SpamSieve does not train
/// itself with the message.
pub fn score_event(raw: &[u8], origin: &Origin) -> Result<Retained<Descriptor>, Error> {
    let event = message_event(SCORE, raw, origin)?;
    event.setParamDescriptor_forKeyword(&Descriptor::descriptorWithBoolean(0), AUTOMATIC);
    Ok(event)
}

/// The event that teaches SpamSieve what `raw` is. `raw` must be the same bytes the message
/// was scored with.
pub fn train_event(
    raw: &[u8],
    origin: &Origin,
    category: Category,
) -> Result<Retained<Descriptor>, Error> {
    let id = match category {
        Category::Spam => TRAIN_SPAM,
        Category::Good => TRAIN_GOOD,
    };
    message_event(id, raw, origin)
}

/// An event about one message: `raw`, its bytes as they are, and where it is.
fn message_event(id: u32, raw: &[u8], origin: &Origin) -> Result<Retained<Descriptor>, Error> {
    let target = Descriptor::descriptorWithBundleIdentifier(&NSString::from_str(BUNDLE_ID));
    let event =
        Descriptor::appleEventWithEventClass_eventID_targetDescriptor_returnID_transactionID(
            EVENT_CLASS,
            id,
            Some(&target),
            AUTO_RETURN_ID,
            ANY_TRANSACTION,
        );
    let message =
        Descriptor::descriptorWithDescriptorType_data(TYPE_CHAR, Some(&NSData::with_bytes(raw)))
            .ok_or(Error::Event)?;
    event.setParamDescriptor_forKeyword(&message, MESSAGE);

    let from = Descriptor::recordDescriptor();
    for (key, value) in [
        (b"sApN", env!("CARGO_PKG_NAME")),
        (b"sApV", env!("CARGO_PKG_VERSION")),
        (b"sInV", SDK_VERSION),
        (b"sSou", origin.context),
        (b"sMaN", origin.account),
        (b"sMxN", origin.mailbox),
    ] {
        let value = Descriptor::descriptorWithString(&NSString::from_str(value));
        from.setDescriptor_forKeyword(&value, code(key));
    }
    event.setParamDescriptor_forKeyword(&from, ORIGIN);
    Ok(event)
}

/// Sends a `score_event` and gives back the score. Blocks until SpamSieve answers.
pub fn score(event: &Descriptor) -> Result<u8, Error> {
    send(event).and_then(|reply| score_in(&reply))
}

/// Sends a `train_event`. Blocks until SpamSieve answers.
pub fn train(event: &Descriptor) -> Result<(), Error> {
    send(event).map(drop)
}

/// Sends `event` and gives back an answer that is no error. Tried again when SpamSieve does
/// not answer in time, as the SDK does, for training too.
fn send(event: &Descriptor) -> Result<Retained<Descriptor>, Error> {
    let mut tried = 1;
    loop {
        let answer = event
            .sendEventWithOptions_timeout_error(NSAppleEventSendOptions::WaitForReply, SEND_TIMEOUT)
            .map_err(|e: Retained<NSError>| {
                Error::of(e.code(), e.localizedDescription().to_string())
            })
            .and_then(|reply| refusal_in(&reply).map_or(Ok(reply), Err));
        match answer {
            Err(Error::TimedOut) if tried < TRIES => tried += 1,
            answer => return answer,
        }
    }
}

/// The error an answer holds, if any.
fn refusal_in(reply: &Descriptor) -> Option<Error> {
    let number = reply.paramDescriptorForKeyword(ERROR_NUMBER)?.int32Value();
    if number == 0 {
        return None;
    }
    let text = reply
        .paramDescriptorForKeyword(ERROR_TEXT)
        .and_then(|text| text.stringValue())
        .map_or_else(|| "no description".into(), |text| text.to_string());
    Some(Error::of(number as isize, text))
}

fn score_in(reply: &Descriptor) -> Result<u8, Error> {
    reply
        .paramDescriptorForKeyword(DIRECT_OBJECT)
        .and_then(|score| u8::try_from(score.int32Value()).ok())
        .filter(|score| *score <= 100)
        .ok_or(Error::NoScore)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HERE: Origin = Origin {
        context: "test.menu",
        account: "Test",
        mailbox: "INBOX",
    };

    fn reply(params: &[(u32, i32)]) -> Retained<Descriptor> {
        let reply =
            Descriptor::appleEventWithEventClass_eventID_targetDescriptor_returnID_transactionID(
                code(b"aevt"),
                code(b"ansr"),
                None,
                AUTO_RETURN_ID,
                ANY_TRANSACTION,
            );
        for (key, value) in params {
            reply.setParamDescriptor_forKeyword(&Descriptor::descriptorWithInt32(*value), *key);
        }
        reply
    }

    #[test]
    fn the_event_carries_the_message_byte_for_byte() {
        let raw = b"Subject: \xff\x00 caf\xc3\xa9\r\n\r\nline\r\n";
        let event = score_event(raw, &HERE).unwrap();
        assert_eq!((event.eventClass(), event.eventID()), (EVENT_CLASS, SCORE));
        let message = event.paramDescriptorForKeyword(MESSAGE).unwrap();
        assert_eq!(message.descriptorType(), TYPE_CHAR);
        assert_eq!(message.data().to_vec(), raw);
    }

    #[test]
    fn the_event_says_where_it_is_from_and_asks_for_no_training() {
        let event = score_event(b"x", &HERE).unwrap();
        let from = event.paramDescriptorForKeyword(ORIGIN).unwrap();
        let context = from.descriptorForKeyword(code(b"sSou")).unwrap();
        assert_eq!(context.stringValue().unwrap().to_string(), "test.menu");
        let automatic = event.paramDescriptorForKeyword(AUTOMATIC).unwrap();
        assert_eq!(automatic.booleanValue(), 0);
    }

    #[test]
    fn only_a_score_from_0_to_100_counts() {
        for score in [0, 49, 50, 100] {
            assert_eq!(score_in(&reply(&[(DIRECT_OBJECT, score)])), Ok(score as u8));
        }
        for score in [-1, 101, 300] {
            assert_eq!(
                score_in(&reply(&[(DIRECT_OBJECT, score)])),
                Err(Error::NoScore)
            );
        }
        assert_eq!(score_in(&reply(&[])), Err(Error::NoScore));
    }

    #[test]
    fn an_error_in_the_answer_is_told() {
        let refused = reply(&[(ERROR_NUMBER, -1743), (DIRECT_OBJECT, 10)]);
        assert_eq!(refusal_in(&refused), Some(Error::NotPermitted));
        assert_eq!(refusal_in(&reply(&[(ERROR_NUMBER, 0)])), None);
        assert_eq!(refusal_in(&reply(&[])), None);
    }

    #[test]
    fn training_says_spam_or_good_with_the_bytes_that_were_scored() {
        let raw = b"Subject: \xff\r\n\r\nline\r\n";
        let scored = score_event(raw, &HERE).unwrap();
        let scored = scored.paramDescriptorForKeyword(MESSAGE).unwrap().data();
        for (category, id) in [(Category::Spam, b"addS"), (Category::Good, b"addG")] {
            let event = train_event(raw, &HERE, category).unwrap();
            assert_eq!(
                (event.eventClass(), event.eventID()),
                (EVENT_CLASS, code(id))
            );
            let trained = event.paramDescriptorForKeyword(MESSAGE).unwrap().data();
            assert_eq!(trained.to_vec(), scored.to_vec());
            assert!(event.paramDescriptorForKeyword(ORIGIN).is_some());
            assert!(event.paramDescriptorForKeyword(AUTOMATIC).is_none());
        }
    }
}
