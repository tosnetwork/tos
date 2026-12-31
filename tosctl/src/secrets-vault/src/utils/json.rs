/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::errors::error::VaultError;

/// Parses JSON that may hold secret material. The error names `what` and the
/// reason, never a value: the parser's own message quotes the text it refused.
pub(crate) fn parse<T: serde::de::DeserializeOwned>(what: &str, text: &[u8]) -> anyhow::Result<T> {
    serde_json::from_slice(text).map_err(|error| {
        use serde_json::error::Category;

        // The only message kept whole: it quotes a field name of this crate.
        let message = error.to_string();
        let reason = match error.classify() {
            Category::Data if message.starts_with("missing field `") => message,
            Category::Data => format!(
                "a field has the wrong type or value at line {} column {}",
                error.line(),
                error.column()
            ),
            Category::Eof => "the JSON text ends too early".to_string(),
            Category::Syntax | Category::Io => format!(
                "the text is not valid JSON at line {} column {}",
                error.line(),
                error.column()
            ),
        };
        VaultError::DeserializationError { message: format!("{what}: {reason}"), source: None }
            .into()
    })
}
