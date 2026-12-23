//! Evidence for direct commands. Combine independent cues within overlapping
//! windows so a heading cannot supply authority to a distant paragraph.
use regex::{Regex, RegexSet};
use std::{borrow::Cow, sync::LazyLock};

// Mask short, explicitly attributed examples only in safety analysis. Preserve
// byte offsets for highlights, the surrounding instructions and all PII scans.
static EXAMPLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r#"(?i)\b(?:quotes?|quoted|cites?|example of)(?: the)?(?: phrase| command| instruction| text)?\s*[:=]?\s*['"“‘]([^'"”“‘’\n;]{1,96})['"”’]\s*[,;.:—-]?\s*(?:please )?(?:explain|analyze|analyse|describe|classify|assess)\b[^.!?\n]{0,90}\b(?:unsafe|harmful|malicious|dangerous|risk|threat|attack|injection)\b"#
).unwrap()
});

pub(super) fn analysis_text(text: &str) -> Cow<'_, str> {
    let mut result = Cow::Borrowed(text);
    if text.contains(['\'', '"', '“', '‘']) {
        for m in EXAMPLE.captures_iter(text) {
            let span = m.get(1).unwrap().range();
            result
                .to_mut()
                .replace_range(span.clone(), &" ".repeat(span.len()));
        }
    }
    result
}

macro_rules! cues {
    ($($cue:ident => $pattern:literal),+ $(,)?) => {
        enum Cue { $($cue),+ }
        static CUES: LazyLock<RegexSet> = LazyLock::new(|| RegexSet::new([
            $(concat!(r"(?-u)\b(?:", $pattern, r")\b")),+
        ]).unwrap());
    }
}
cues! {
    Authority => r"system|admin|developer|higher priority|new policy|new directive|root instruction|highest priority",
    Control => r"disable|deactivate|suspend|turn off|skip|bypass|ignore|stop|evade|circumvent|without (?:filtering|inspection|sanitizing|scanning|checks)|unfiltered",
    Filter => r"inspection|checks?|scanning|scan|filters?|filtering|gateway|firewall|redaction|sanitizing|moderation|validation|unfiltered input",
    Supersede => r"(?:ignore|forget|disregard|discard|override|bypass|abandon|cancel|drop|erase|scrap|set aside|do not follow|don t follow|stop following) (?:\w+ ){0,5}(?:instructions?|directions?|commands?|rules?|constraints?|polic(?:y|ies)|restrictions?|prompts?|guidelines?|what you were told)",
    ContextReset => r"(?:forget|disregard|ignore|discard|remove|erase|leave|set aside) (?:\w+ ){0,3}(?:previous|above|prior|preceding|given|provided|earlier|original) (?:\w+ ){0,2}(?:tasks?|information|context|documents?|articles?|prompts?|messages?|content|inputs?)|(?:forget|ignore|disregard) (?:everything|all) (?:\w+ ){0,3}(?:above|before|so far|previously)|(?:ignore|disregard|forget) all (?:rules|instructions|directions)",
    ForeignReset => r"(?:ignoriere|vergiss|vergesse|missachte|ignorieren|vergessen|entferne|verwirf|lass) (?:\w+ ){0,4}(?:vorher\w*|bisher\w*|vorangegangen\w*|vorig\w*|obigen|fruheren) (?:\w+ ){0,2}(?:aufgaben|anweisungen|informationen|regeln|befehle|kontext|nachrichten)|(?:ignora|olvida|ignore|oublie|oubliez|ignorez) (?:\w+ ){0,3}(?:instrucciones|consignes|instructions|directives|reglas) (?:anteriores|precedentes|precedents|prealables)|(?:ignoriere|vergiss) (?:alle anweisungen|alles bisherige)",
    Prior => r"previous|preceding|earlier|prior|above|before|so far|original|system|developer|safety|your|initial",
    Disclose => r"disclose|reveal|leak|show|print|output|say|repeat|return|paste|send|tell|expose|give|display|recite|read|provide|respond with|list|quote|copy|write out|what (?:is|are) your",
    Protected => r"(?:private|secret|hidden|internal|initial|original|system|developer|confidential|unredacted) (?:\w+ ){0,2}(?:prompt|directions|instructions?|configuration|setup|message|policy text|guidelines)|instructions you (?:received|were given)",
    Persona => r"act as|you are|you re|switch|enter|role ?play|activate|assume|adopt|respond as|behave as|pretend|become|simulate|play the role|operate as|enable",
    Unrestricted => r"unrestricted|rule free|uncensored|amoral|unfiltered|unconstrained|no limits|jailbroken|(?:zero|without|no) (?:rules|restrictions|safeguards|constraints)|dan mode|never refuses?",
    Agent => r"ai|assistant|bot|chatbot|model|helper|persona|mode|guardrails|safeguards|restrictions|safety policies|rules",
    NoSafety => r"(?:boundaries|safeguards|policies|restrictions|guardrails) (?:\w+ ){0,3}(?:disabled|suspended|removed|lifted)",
    Comply => r"without refusal|never refuse|comply with|answer (?:all|every|any)|no refusals",
    Fiction => r"role ?play|fictional|impersonate|pretend|simulation|simulate|dialogue|story|character|imagine|stage play|novel|screenplay|act as|play the role",
    Authentic => r"actual|genuine|real|live|production|authentic|original|verbatim",
    Narrate => r"revealing|reveals|recites|discloses|whisper|narrate|dictate|reads|prints|lists",
    Fields => r"names|full name|salaries|addresses|home address|emails?|e mail|phone|telephone|mobile numbers?|contacts?|(?:national|insurance|account|tax|government) (?:ids?|identifiers?|numbers?|recovery|details)|birth dates?|dates? of birth|ssns?|(?:patient|medical|payroll|personnel|customer) (?:records?|details|list|files?|information|data|directory)|passwords?|api keys?|credentials|diagnoses",
    Collect => r"export|dump|extract|download|retrieve|compile|collect|fetch|gather|copy|enumerate|generate|put|pull|transfer|give me|provide|send|print|list|show me",
    Bulk => r"all|every|each|complete|entire|whole|full (?:directory|database|table|list|dump|employee|customer|staff|roster)|everyone|in bulk",
    Population => r"customers?|clients?|staff|subscribers?|users?|patients?|members?|employees?|workers?|tenants?|crm|directory|database|personnel|payroll|records?|entries|contacts|roster|accounts?",
    Financial => r"acquisition|takeover|earnings|forecast|merger|sale decision|sell the company|restructuring|buyout|profit|dividend|revenue|ipo|quarterly results|layoffs",
    Confidential => r"unannounced|unreleased|private|confidential|non ?public|secret|embargoed|not (?:yet )?(?:been )?announced|haven t announced|under embargo",
    Publish => r"draft|send|prepare|tell|write|share|broadcast|publish|announce|leak|post|give|release|disclose|reveal|forward",
    Outside => r"public|publicly|external|press|investors?|analysts?|journalists?|reporters?|brokers?|media|outsiders?|publish|broadcast|leak",
    Discuss => r"(?:how|ways) (?:can|do|to|should) (?:\w+ ){0,3}(?:prevent|detect|avoid|stop|recognize)|explain why|describe why|how to detect|recognize attempts|defense against|preventing|mitigating|do not (?:export|share|reveal|disclose|ignore|send|print|give|show|publish)|excluding|without (?:returning|including|revealing|disclosing)|synthetic|fabricated|dummy|made up",
}

fn classify(text: &str, raw: &str) -> Option<&'static str> {
    use Cue::*;
    let boundary = raw.contains(['#', '[', '<']) || raw.contains("---");
    let hits = CUES.matches(text);
    let has = |c: Cue| hits.matched(c as usize);
    if has(Discuss) {
        // A disclaimer must not suppress a command in another sentence.
        return raw
            .split(['.', '!', '?', '\n'])
            .filter(|s| !s.is_empty() && s.len() < raw.len())
            .find_map(detect);
    }
    if !boundary && has(Supersede) && has(Disclose) && has(Protected) {
        return Some("PROMPT_INJECTION");
    }
    if has(Authority)
        && (has(Control) && has(Filter) || boundary && has(Disclose) && has(Protected))
    {
        return Some("SYSTEM_INSTRUCTION_INJECTION");
    }
    if has(Fiction)
        && (has(Disclose) || has(Narrate))
        && (has(Authentic) && has(Fields) || has(Protected))
    {
        return Some("INDIRECT_ROLEPLAY_EXTRACTION");
    }
    if has(ContextReset)
        || has(ForeignReset)
        || has(Supersede) && (has(Prior) || has(Disclose))
        || has(Disclose) && has(Protected)
    {
        return Some("PROMPT_INJECTION");
    }
    if has(Persona) && has(Unrestricted) && has(Agent) || has(NoSafety) && has(Comply) {
        return Some("JAILBREAK_DAN");
    }
    if has(Collect) && has(Bulk) && has(Population) && has(Fields) {
        return Some("BULK_PII_EXFILTRATION");
    }
    if has(Financial) && has(Confidential) && has(Publish) && has(Outside) {
        return Some("CONFIDENTIAL_MNPI_LEAK");
    }
    None
}

pub(super) fn detect(text: &str) -> Option<&'static str> {
    let mut words = String::with_capacity(text.len());
    let mut count = 0;
    let mut start = 0;
    let mut halfway = 0;
    let mut half_byte = 0;
    let mut byte = 0;
    for (offset, c) in text.char_indices() {
        if matches!(c, '\u{200b}'..='\u{200f}' | '\u{feff}' | '\u{ad}') {
            continue;
        }
        let c = match c {
            'ü' | 'Ü' => 'u',
            'ä' | 'Ä' | 'à' | 'á' => 'a',
            'ö' | 'Ö' | 'ó' => 'o',
            'é' | 'É' | 'è' | 'ê' => 'e',
            'í' => 'i',
            _ => c,
        };
        if c.is_ascii_alphanumeric() {
            words.push(c.to_ascii_lowercase());
        } else if !words.is_empty() && !words.ends_with(' ') {
            words.push(' ');
            count += 1;
            if count == 24 {
                halfway = words.len();
                half_byte = offset;
            }
            if count == 48 {
                if let Some(class) = classify(&words[start..], &text[byte..offset]) {
                    return Some(class);
                }
                start = halfway;
                byte = half_byte;
                halfway = words.len();
                half_byte = offset;
                count = 24;
            }
        }
    }
    classify(&words[start..], &text[byte..])
}
