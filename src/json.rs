/// Minimal zero-dependency JSON emitter and simple key=value config helpers.

pub fn escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(Clone, Debug)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
}

impl JsonVal {
    pub fn obj() -> JsonObj {
        JsonObj { fields: Vec::new() }
    }

    pub fn arr() -> JsonArr {
        JsonArr { items: Vec::new() }
    }

    pub fn to_json_string(&self) -> String {
        let mut buf = String::new();
        self.write_to(&mut buf);
        buf
    }

    pub fn write_to(&self, out: &mut String) {
        match self {
            JsonVal::Null => out.push_str("null"),
            JsonVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            JsonVal::Int(i) => out.push_str(&i.to_string()),
            JsonVal::Uint(u) => out.push_str(&u.to_string()),
            JsonVal::Str(s) => out.push_str(&escape_str(s)),
            JsonVal::Arr(items) => {
                out.push('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    item.write_to(out);
                }
                out.push(']');
            }
            JsonVal::Obj(fields) => {
                out.push('{');
                for (idx, (k, v)) in fields.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    out.push_str(&escape_str(k));
                    out.push(':');
                    v.write_to(out);
                }
                out.push('}');
            }
        }
    }
}

pub struct JsonObj {
    fields: Vec<(String, JsonVal)>,
}

impl JsonObj {
    pub fn field(mut self, key: impl Into<String>, val: JsonVal) -> Self {
        self.fields.push((key.into(), val));
        self
    }

    pub fn str(self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.field(key, JsonVal::Str(val.into()))
    }

    pub fn opt_str(self, key: impl Into<String>, val: Option<String>) -> Self {
        match val {
            Some(s) => self.field(key, JsonVal::Str(s)),
            None => self.field(key, JsonVal::Null),
        }
    }

    pub fn bool(self, key: impl Into<String>, val: bool) -> Self {
        self.field(key, JsonVal::Bool(val))
    }

    pub fn int(self, key: impl Into<String>, val: i64) -> Self {
        self.field(key, JsonVal::Int(val))
    }

    pub fn uint(self, key: impl Into<String>, val: u64) -> Self {
        self.field(key, JsonVal::Uint(val))
    }

    pub fn build(self) -> JsonVal {
        JsonVal::Obj(self.fields)
    }
}

pub struct JsonArr {
    items: Vec<JsonVal>,
}

impl JsonArr {
    pub fn push(&mut self, val: JsonVal) {
        self.items.push(val);
    }

    pub fn from_strings(list: &[String]) -> JsonVal {
        JsonVal::Arr(list.iter().cloned().map(JsonVal::Str).collect())
    }

    pub fn build(self) -> JsonVal {
        JsonVal::Arr(self.items)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_control_chars_and_quotes() {
        let s = escape_str("a\"b\\c\n\t\x01");
        assert_eq!(s, "\"a\\\"b\\\\c\\n\\t\\u0001\"");
    }

    #[test]
    fn builds_nested_json_object() {
        let val = JsonVal::obj()
            .str("name", "flyksu")
            .uint("score", 95)
            .bool("ok", true)
            .field("tags", JsonArr::from_strings(&["a".into(), "b".into()]))
            .build();
        assert_eq!(
            val.to_json_string(),
            "{\"name\":\"flyksu\",\"score\":95,\"ok\":true,\"tags\":[\"a\",\"b\"]}"
        );
    }
}
