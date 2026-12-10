/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use anyhow::Context;
use chain_block::{Cell, SliceData, read_single_root_boc};
use num::Num;
use tl_api::tos::tvm::StackEntry;

#[derive(Debug)]
pub struct TvmStackParser {
    pub stack: Vec<StackEntry>,
}

impl TvmStackParser {
    pub fn new(stack: Vec<StackEntry>) -> Self {
        Self { stack }
    }

    pub fn decimal_string(&self, index: usize) -> anyhow::Result<&str> {
        let entry = self.entry(index)?;
        let decimal = entry
            .number()
            .ok_or(anyhow::anyhow!(
                "stack entry is not a number: index={}, entry={:?}",
                index,
                entry
            ))?
            .number();
        Ok(decimal)
    }

    pub fn number_bytes(&self, index: usize, size: usize) -> anyhow::Result<Vec<u8>> {
        let decimal = self.decimal_string(index)?;
        let number = if decimal.starts_with("0x") {
            num::BigUint::from_str_radix(decimal.get(2..).unwrap(), 16)
        } else {
            num::BigUint::from_str_radix(decimal, 10)
        }
        .map_err(|e| anyhow::anyhow!("Failed to parse decimal string: {}: {}", decimal, e))?;
        let mut bytes = number.to_bytes_be();
        let mut result = vec![0u8; size];
        result.fill(0);
        let start = if bytes.len() <= size {
            size - bytes.len()
        } else {
            bytes.truncate(size);
            0
        };
        result[start..].copy_from_slice(&bytes);
        Ok(result)
    }

    /// Get a slice of the stack entry at the given index
    pub fn cell(&self, index: usize) -> anyhow::Result<Cell> {
        let entry = self.entry(index)?;
        let boc = entry
            .cell()
            .ok_or_else(|| anyhow::anyhow!("stack entry is not a cell: index={}", index))?;
        let cell = read_single_root_boc(&boc.bytes)
            .map_err(|e| anyhow::anyhow!("invalid boc: index={}: {}", index, e))?;
        Ok(cell)
    }

    /// A cell, or `None` for a null entry. The node writes a null as a list
    /// with no elements, since a null is the empty list.
    pub fn cell_opt(&self, index: usize) -> anyhow::Result<Option<Cell>> {
        let entry = self.entry(index)?;
        match entry {
            StackEntry::Tvm_StackEntryUnsupported => return Ok(None),
            StackEntry::Tvm_StackEntryList(list) if list.list.elements().is_empty() => {
                return Ok(None);
            }
            _ => {}
        }
        let boc = entry
            .cell()
            .ok_or_else(|| anyhow::anyhow!("stack entry is not a cell: index={}", index))?;
        let cell = read_single_root_boc(&boc.bytes)
            .map_err(|e| anyhow::anyhow!("invalid boc: index={}: {}", index, e))?;
        Ok(Some(cell))
    }

    pub fn i64(&self, index: usize) -> anyhow::Result<i64> {
        let mut decimal = self.decimal_string(index)?;
        let minus = if decimal.starts_with("-") {
            decimal = decimal
                .get(1..)
                .ok_or_else(|| anyhow::anyhow!("invalid number format: {}", decimal))?;
            if decimal.is_empty() {
                return Err(anyhow::anyhow!("invalid number format: {}", decimal));
            }
            true
        } else {
            false
        };
        let num = if decimal.starts_with("0x") {
            let hex_str = decimal
                .get(2..)
                .ok_or_else(|| anyhow::anyhow!("invalid hex format: {}", decimal))?;
            if hex_str.is_empty() {
                return Err(anyhow::anyhow!("invalid hex format: {}", decimal));
            }
            i64::from_str_radix(hex_str, 16)
                .context(format!("parse i64 from hex: item={}", index))?
        } else {
            if decimal.is_empty() {
                return Err(anyhow::anyhow!("invalid number format: empty number string"));
            }
            decimal.parse::<i64>().context(format!("parse i64 from decimal: item={}", index))?
        };
        Ok(if minus { -num } else { num })
    }

    pub fn u64(&self, index: usize) -> anyhow::Result<u64> {
        let number = self.decimal_string(index)?;
        if number.starts_with('-') {
            anyhow::bail!("number is negative: index={}, value={}", index, number);
        }
        if let Some(hex) = number.strip_prefix("0x") {
            u64::from_str_radix(hex, 16).context(format!("parse u64 from hex: item={}", index))
        } else {
            number.parse::<u64>().context(format!("parse u64 from decimal: item={}", index))
        }
    }

    pub fn slice(&self, index: usize) -> anyhow::Result<SliceData> {
        let entry = self.entry(index)?;
        let bytes = entry
            .slice()
            .ok_or_else(|| anyhow::anyhow!("stack entry is not a slice: index={}", index))?
            .bytes
            .clone();
        // The JSON-RPC server serializes slice entries as a single-cell BOC;
        // raw bit payloads (without the BOC magic) are kept as-is.
        if bytes.starts_with(&[0xb5, 0xee, 0x9c, 0x72]) {
            let cell = read_single_root_boc(&bytes)
                .map_err(|e| anyhow::anyhow!("invalid slice boc: index={}: {}", index, e))?;
            return SliceData::load_cell(cell)
                .map_err(|e| anyhow::anyhow!("invalid slice cell: index={}: {}", index, e));
        }
        let bit_len = bytes.len() * 8;
        Ok(SliceData::from_raw(bytes, bit_len))
    }

    /// Whether the entry is a TVM `null`. This node's JSON-RPC renders `null`
    /// as an empty `tvm.stackEntryList`; an unsupported entry is accepted
    /// too. A number is never `null` here, even zero: a getter that returns
    /// an integer must not read as one that returned nothing.
    pub fn is_null(&self, index: usize) -> anyhow::Result<bool> {
        Ok(match self.entry(index)? {
            StackEntry::Tvm_StackEntryUnsupported => true,
            StackEntry::Tvm_StackEntryList(list) => list.list.elements().is_empty(),
            _ => false,
        })
    }

    pub fn bool(&self, index: usize) -> anyhow::Result<bool> {
        Ok(self.i64(index)? != 0)
    }

    pub fn list(&self, index: usize) -> anyhow::Result<TvmStackParser> {
        let entry = self.stack.get(index).ok_or_else(|| {
            anyhow::anyhow!("stack index out of bounds: index={}, len={}", index, self.stack.len())
        })?;
        Ok(Self::new(
            entry.list().ok_or(anyhow::anyhow!("stack entry is not a list"))?.elements().clone(),
        ))
    }

    pub fn list_or_empty(&self, index: usize) -> anyhow::Result<TvmStackParser> {
        let entry = self.entry(index)?;
        match entry {
            StackEntry::Tvm_StackEntryList(list) => Ok(Self::new(list.list.elements().clone())),
            StackEntry::Tvm_StackEntryUnsupported => Ok(Self::new(Vec::new())),
            // FunC nil is serialized by this node's JSON-RPC stack renderer as
            // tvm.stackEntryNumber(0), as observed from participant_list_extended.
            // A nonzero number is not an empty list and must remain an error.
            StackEntry::Tvm_StackEntryNumber(_) if self.i64(index)? == 0 => {
                Ok(Self::new(Vec::new()))
            }
            // The node's JSON-RPC renderer currently checks is_tuple before
            // is_list. A non-empty TVM cons list satisfies both predicates,
            // so it arrives as nested two-element tuples. Flatten only a
            // proper cons chain ending in nil (number zero in this renderer);
            // reject any other tuple shape or tail.
            StackEntry::Tvm_StackEntryTuple(_) => {
                let mut elements = Vec::new();
                let mut current = entry;
                loop {
                    match current {
                        StackEntry::Tvm_StackEntryTuple(pair) => {
                            let slots = pair.tuple.elements();
                            anyhow::ensure!(
                                slots.len() == 2,
                                "stack cons list has a non-pair tuple: index={index}"
                            );
                            elements.push(slots[0].clone());
                            current = &slots[1];
                        }
                        StackEntry::Tvm_StackEntryUnsupported => return Ok(Self::new(elements)),
                        StackEntry::Tvm_StackEntryNumber(number)
                            if number.number.number() == "0" =>
                        {
                            return Ok(Self::new(elements));
                        }
                        // The same node renders a proper nonempty cons chain
                        // with an explicit empty tvm.stackEntryList terminator.
                        // Only an empty list may terminate the chain.
                        StackEntry::Tvm_StackEntryList(list) if list.list.elements().is_empty() => {
                            return Ok(Self::new(elements));
                        }
                        _ => anyhow::bail!(
                            "stack cons list has a non-null tail: index={index}, tail={current:?}"
                        ),
                    }
                }
            }
            _ => Err(anyhow::anyhow!("stack entry is not a list: index={}", index)),
        }
    }

    pub fn tuple(&self, index: usize) -> anyhow::Result<TvmStackParser> {
        let entry = self.stack.get(index).ok_or_else(|| {
            anyhow::anyhow!("stack index out of bounds: index={}, len={}", index, self.stack.len())
        })?;
        Ok(Self::new(
            entry
                .tuple()
                .ok_or(anyhow::anyhow!("stack entry is not a tuple: index={}", index))?
                .elements()
                .clone(),
        ))
    }

    fn entry(&self, index: usize) -> anyhow::Result<&StackEntry> {
        self.stack.get(index).ok_or_else(|| {
            anyhow::anyhow!("stack index out of bounds: index={}, len={}", index, self.stack.len())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_block::{BuilderData, Cell, IBitstring, write_boc};
    use tl_api::tos::tvm::{
        List, Number, Tuple, cell, list,
        numberdecimal::NumberDecimal,
        slice,
        stackentry::{
            StackEntryCell, StackEntryList, StackEntryNumber, StackEntrySlice, StackEntryTuple,
        },
        tuple,
    };

    fn create_number_entry(value: &str) -> StackEntry {
        StackEntry::Tvm_StackEntryNumber(StackEntryNumber {
            number: Number::Tvm_NumberDecimal(NumberDecimal { number: value.to_string() }),
        })
    }

    fn create_list_entry(elements: Vec<StackEntry>) -> StackEntry {
        StackEntry::Tvm_StackEntryList(StackEntryList {
            list: List::Tvm_List(list::List { elements }),
        })
    }

    fn create_tuple_entry(elements: Vec<StackEntry>) -> StackEntry {
        StackEntry::Tvm_StackEntryTuple(StackEntryTuple {
            tuple: Tuple::Tvm_Tuple(tuple::Tuple { elements }),
        })
    }

    fn create_unsupported_entry() -> StackEntry {
        StackEntry::Tvm_StackEntryUnsupported
    }

    fn create_cell_entry(cell: &Cell) -> StackEntry {
        let boc = write_boc(cell).unwrap();
        StackEntry::Tvm_StackEntryCell(StackEntryCell { cell: cell::Cell { bytes: boc } })
    }

    fn create_slice_entry(bytes: Vec<u8>) -> StackEntry {
        StackEntry::Tvm_StackEntrySlice(StackEntrySlice { slice: slice::Slice { bytes } })
    }

    #[test]
    fn is_null_accepts_only_the_null_renderings() {
        let slice = create_slice_entry(vec![0x80]);
        let parser = TvmStackParser::new(vec![
            create_list_entry(Vec::new()),
            create_unsupported_entry(),
            create_number_entry("0"),
            create_list_entry(vec![create_number_entry("1")]),
            slice,
            create_tuple_entry(Vec::new()),
        ]);
        let observed = (0..6).map(|index| parser.is_null(index).unwrap()).collect::<Vec<_>>();
        assert_eq!(observed, [true, true, false, false, false, false]);
        assert!(parser.is_null(6).is_err(), "an index past the stack is an error, not null");
    }

    #[test]
    fn test_new() {
        let stack = vec![create_number_entry("123"), create_number_entry("456")];
        let parser = TvmStackParser::new(stack.clone());
        assert_eq!(parser.stack.len(), 2);
    }

    #[test]
    fn test_decimal_string_success() {
        let stack = vec![
            create_number_entry("123"),
            create_number_entry("0x456"),
            create_number_entry("-789"),
            create_number_entry("-0x1"),
        ];
        let parser = TvmStackParser::new(stack);

        assert_eq!(parser.decimal_string(0).unwrap(), "123");
        assert_eq!(parser.decimal_string(1).unwrap(), "0x456");
        assert_eq!(parser.decimal_string(2).unwrap(), "-789");
        assert_eq!(parser.decimal_string(3).unwrap(), "-0x1");
    }

    #[test]
    fn test_decimal_string_error_not_number() {
        let stack = vec![create_list_entry(vec![])];
        let parser = TvmStackParser::new(stack);

        let result = parser.decimal_string(0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("stack entry is not a number"));
    }

    #[test]
    fn test_decimal_string_error_index_out_of_bounds() {
        let stack = vec![create_number_entry("123")];
        let parser = TvmStackParser::new(stack);

        let result = parser.decimal_string(1);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("stack index out of bounds"));
    }

    #[test]
    fn test_bytes_success_exact_size() {
        let stack = vec![create_number_entry("255")];
        let parser = TvmStackParser::new(stack);

        let result = parser.number_bytes(0, 1).unwrap();
        assert_eq!(result, vec![255u8]);
    }

    #[test]
    fn test_bytes_success_with_padding() {
        let stack = vec![create_number_entry("255")];
        let parser = TvmStackParser::new(stack);

        let result = parser.number_bytes(0, 4).unwrap();
        assert_eq!(result, vec![0u8, 0u8, 0u8, 255u8]);
    }

    #[test]
    fn test_bytes_success_large_number() {
        let stack = vec![create_number_entry("65535")];
        let parser = TvmStackParser::new(stack);

        let result = parser.number_bytes(0, 2).unwrap();
        assert_eq!(result, vec![255u8, 255u8]);
    }

    #[test]
    fn test_u64_hex_and_decimal() {
        let parser = TvmStackParser::new(vec![
            create_number_entry("18446744073709551615"),
            create_number_entry("0xffffffffffffffff"),
        ]);

        assert_eq!(parser.u64(0).unwrap(), u64::MAX);
        assert_eq!(parser.u64(1).unwrap(), u64::MAX);
    }

    #[test]
    fn test_slice() {
        let parser = TvmStackParser::new(vec![create_slice_entry(vec![0xaa, 0x55])]);
        let slice = parser.slice(0).unwrap();

        assert_eq!(slice.remaining_bits(), 16);
        assert_eq!(slice.get_bytestring(0), vec![0xaa, 0x55]);
    }

    #[test]
    fn test_slice_boc_encoded() {
        // The JSON-RPC server sends slice entries as a single-cell BOC.
        let mut builder = BuilderData::new();
        builder.append_u32(0xDEADBEEF).unwrap();
        let cell = builder.into_cell().unwrap();
        let boc = write_boc(&cell).unwrap();
        let parser = TvmStackParser::new(vec![create_slice_entry(boc)]);
        let mut slice = parser.slice(0).unwrap();

        assert_eq!(slice.get_next_u32().unwrap(), 0xDEADBEEF);
        assert_eq!(slice.remaining_bits(), 0);
    }

    #[test]
    fn test_bytes_success_truncation() {
        let stack = vec![create_number_entry("16777215")]; // 0xFFFFFF
        let parser = TvmStackParser::new(stack);

        let result = parser.number_bytes(0, 2).unwrap();
        assert_eq!(result, vec![255u8, 255u8]);
    }

    #[test]
    fn test_bytes_success_zero() {
        let stack = vec![create_number_entry("0")];
        let parser = TvmStackParser::new(stack);

        let result = parser.number_bytes(0, 4).unwrap();
        assert_eq!(result, vec![0u8, 0u8, 0u8, 0u8]);
    }

    #[test]
    fn test_bytes_error_invalid_decimal() {
        let stack = vec![create_number_entry("invalid")];
        let parser = TvmStackParser::new(stack);

        let result = parser.number_bytes(0, 4);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Failed to parse decimal string"));
    }

    #[test]
    fn test_i64_success_decimal_positive() {
        let stack = vec![create_number_entry("12345")];
        let parser = TvmStackParser::new(stack);

        assert_eq!(parser.i64(0).unwrap(), 12345);
    }

    #[test]
    fn test_i64_success_decimal_negative() {
        let stack = vec![create_number_entry("-12345")];
        let parser = TvmStackParser::new(stack);

        assert_eq!(parser.i64(0).unwrap(), -12345);
    }

    #[test]
    fn test_i64_success_hex_positive() {
        let stack = vec![create_number_entry("0xFF")];
        let parser = TvmStackParser::new(stack);

        assert_eq!(parser.i64(0).unwrap(), 255);
    }

    #[test]
    fn test_i64_success_hex_negative() {
        let stack = vec![create_number_entry("-0x1")];
        let parser = TvmStackParser::new(stack);

        assert_eq!(parser.i64(0).unwrap(), -1);
    }

    #[test]
    fn test_i64_success_zero() {
        let stack = vec![create_number_entry("0")];
        let parser = TvmStackParser::new(stack);

        assert_eq!(parser.i64(0).unwrap(), 0);
    }

    #[test]
    fn test_i64_success_max_i64() {
        let stack = vec![create_number_entry("9223372036854775807")];
        let parser = TvmStackParser::new(stack);

        assert_eq!(parser.i64(0).unwrap(), i64::MAX);
    }

    #[test]
    fn test_i64_success_min_i64() {
        // Use MIN + 1 because parsing MIN requires parsing a number larger than i64::MAX
        // which fails. This tests the boundary case without the overflow issue.
        let stack = vec![create_number_entry("-9223372036854775807")];
        let parser = TvmStackParser::new(stack);

        assert_eq!(parser.i64(0).unwrap(), i64::MIN + 1);
    }

    #[test]
    fn test_i64_error_min_i64_overflow() {
        // Test that i64::MIN causes an overflow error when parsed
        let stack = vec![create_number_entry("-9223372036854775808")];
        let parser = TvmStackParser::new(stack);

        let result = parser.i64(0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("parse i64 from decimal"));
    }

    #[test]
    fn test_i64_error_invalid_decimal() {
        let stack = vec![create_number_entry("invalid")];
        let parser = TvmStackParser::new(stack);

        let result = parser.i64(0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("parse i64 from decimal"));
    }

    #[test]
    fn test_i64_error_invalid_hex() {
        let stack = vec![create_number_entry("0xGG")];
        let parser = TvmStackParser::new(stack);

        let result = parser.i64(0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("parse i64 from hex"));
    }

    #[test]
    fn test_i64_error_malformed_minus_only() {
        let stack = vec![create_number_entry("-")];
        let parser = TvmStackParser::new(stack);

        let result = parser.i64(0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("invalid number format"));
    }

    #[test]
    fn test_i64_error_malformed_hex_prefix_only() {
        let stack = vec![create_number_entry("0x")];
        let parser = TvmStackParser::new(stack);

        let result = parser.i64(0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("invalid hex format"));
    }

    #[test]
    fn test_i64_error_malformed_minus_hex_prefix_only() {
        let stack = vec![create_number_entry("-0x")];
        let parser = TvmStackParser::new(stack);

        let result = parser.i64(0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("invalid hex format"));
    }

    #[test]
    fn test_bool_success_true() {
        let stack = vec![create_number_entry("1")];
        let parser = TvmStackParser::new(stack);

        assert_eq!(parser.bool(0).unwrap(), true);
    }

    #[test]
    fn test_bool_success_false() {
        let stack = vec![create_number_entry("0")];
        let parser = TvmStackParser::new(stack);

        assert_eq!(parser.bool(0).unwrap(), false);
    }

    #[test]
    fn test_bool_success_non_zero() {
        let stack = vec![create_number_entry("42")];
        let parser = TvmStackParser::new(stack);

        assert_eq!(parser.bool(0).unwrap(), true);
    }

    #[test]
    fn test_bool_success_negative() {
        let stack = vec![create_number_entry("-1")];
        let parser = TvmStackParser::new(stack);

        assert_eq!(parser.bool(0).unwrap(), true);
    }

    #[test]
    fn test_list_success() {
        let inner_elements =
            vec![create_number_entry("1"), create_number_entry("2"), create_number_entry("3")];
        let stack = vec![create_list_entry(inner_elements.clone())];
        let parser = TvmStackParser::new(stack);

        let result = parser.list(0).unwrap();
        assert_eq!(result.stack.len(), 3);
    }

    #[test]
    fn test_list_success_empty() {
        let stack = vec![create_list_entry(vec![])];
        let parser = TvmStackParser::new(stack);

        let result = parser.list(0).unwrap();
        assert_eq!(result.stack.len(), 0);
    }

    #[test]
    fn test_list_or_empty_unsupported() {
        let stack = vec![create_unsupported_entry()];
        let parser = TvmStackParser::new(stack);

        let result = parser.list_or_empty(0).unwrap();
        assert_eq!(result.stack.len(), 0);
    }

    #[test]
    fn list_or_empty_accepts_only_numeric_nil() {
        assert!(
            TvmStackParser::new(vec![create_number_entry("0")])
                .list_or_empty(0)
                .unwrap()
                .stack
                .is_empty()
        );
        let error = TvmStackParser::new(vec![create_number_entry("1")])
            .list_or_empty(0)
            .unwrap_err()
            .to_string();
        assert!(error.contains("not a list"), "wrong refusal: {error}");
    }

    #[test]
    fn list_or_empty_decodes_only_proper_json_rpc_cons_pairs() {
        let proper = create_tuple_entry(vec![
            create_number_entry("11"),
            create_tuple_entry(vec![create_number_entry("22"), create_number_entry("0")]),
        ]);
        let parsed = TvmStackParser::new(vec![proper]).list_or_empty(0).unwrap();
        assert_eq!(parsed.stack.len(), 2);
        assert_eq!(parsed.i64(0).unwrap(), 11);
        assert_eq!(parsed.i64(1).unwrap(), 22);

        let wrong_tail =
            create_tuple_entry(vec![create_number_entry("11"), create_number_entry("1")]);
        let error = TvmStackParser::new(vec![wrong_tail]).list_or_empty(0).unwrap_err().to_string();
        assert!(error.contains("non-null tail"), "wrong refusal: {error}");
        assert!(error.contains("Tvm_StackEntryNumber"), "tail type was lost: {error}");
        let wrong_arity = create_tuple_entry(vec![create_number_entry("11")]);
        let error =
            TvmStackParser::new(vec![wrong_arity]).list_or_empty(0).unwrap_err().to_string();
        assert!(error.contains("non-pair tuple"), "wrong refusal: {error}");
    }

    #[test]
    fn list_or_empty_accepts_only_empty_list_as_cons_tail() {
        let proper = create_tuple_entry(vec![
            create_number_entry("11"),
            create_tuple_entry(vec![create_number_entry("22"), create_list_entry(vec![])]),
        ]);
        let parsed = TvmStackParser::new(vec![proper]).list_or_empty(0).unwrap();
        assert_eq!(parsed.stack.len(), 2);
        assert_eq!(parsed.i64(0).unwrap(), 11);
        assert_eq!(parsed.i64(1).unwrap(), 22);

        let wrong_tail = create_tuple_entry(vec![
            create_number_entry("11"),
            create_list_entry(vec![create_number_entry("22")]),
        ]);
        let error = TvmStackParser::new(vec![wrong_tail]).list_or_empty(0).unwrap_err().to_string();
        assert!(error.contains("non-null tail"), "wrong refusal: {error}");
        assert!(error.contains("Tvm_StackEntryList"), "tail type was lost: {error}");
    }

    #[test]
    fn test_list_error_not_list() {
        let stack = vec![create_number_entry("123")];
        let parser = TvmStackParser::new(stack);

        let result = parser.list(0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("stack entry is not a list"));
    }

    #[test]
    fn test_list_error_index_out_of_bounds() {
        let stack = vec![create_list_entry(vec![])];
        let parser = TvmStackParser::new(stack);

        let result = parser.list(1);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("stack index out of bounds"));
    }

    #[test]
    fn test_list_nested() {
        let inner_list = create_list_entry(vec![create_number_entry("42")]);
        let outer_elements = vec![inner_list];
        let stack = vec![create_list_entry(outer_elements)];
        let parser = TvmStackParser::new(stack);

        let result = parser.list(0).unwrap();
        assert_eq!(result.stack.len(), 1);
    }

    #[test]
    fn test_tuple_success() {
        let inner_elements = vec![create_number_entry("10"), create_number_entry("20")];
        let stack = vec![create_tuple_entry(inner_elements.clone())];
        let parser = TvmStackParser::new(stack);

        let result = parser.tuple(0).unwrap();
        assert_eq!(result.stack.len(), 2);
    }

    #[test]
    fn test_tuple_success_empty() {
        let stack = vec![create_tuple_entry(vec![])];
        let parser = TvmStackParser::new(stack);

        let result = parser.tuple(0).unwrap();
        assert_eq!(result.stack.len(), 0);
    }

    #[test]
    fn test_tuple_error_not_tuple() {
        let stack = vec![create_number_entry("123")];
        let parser = TvmStackParser::new(stack);

        let result = parser.tuple(0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("stack entry is not a tuple"));
    }

    #[test]
    fn test_tuple_error_index_out_of_bounds() {
        let stack = vec![create_tuple_entry(vec![])];
        let parser = TvmStackParser::new(stack);

        let result = parser.tuple(1);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("stack index out of bounds"));
    }

    #[test]
    fn test_tuple_nested() {
        let inner_tuple = create_tuple_entry(vec![create_number_entry("99")]);
        let outer_elements = vec![inner_tuple];
        let stack = vec![create_tuple_entry(outer_elements)];
        let parser = TvmStackParser::new(stack);

        let result = parser.tuple(0).unwrap();
        assert_eq!(result.stack.len(), 1);
    }

    #[test]
    fn test_complex_workflow() {
        // Test a complex scenario: list containing tuples with numbers
        let tuple1 = create_tuple_entry(vec![create_number_entry("1"), create_number_entry("2")]);
        let tuple2 = create_tuple_entry(vec![create_number_entry("3"), create_number_entry("4")]);
        let list = create_list_entry(vec![tuple1, tuple2]);
        let stack = vec![list];
        let parser = TvmStackParser::new(stack);

        // Get the list
        let list_parser = parser.list(0).unwrap();
        assert_eq!(list_parser.stack.len(), 2);

        // Get first tuple from list
        let tuple1_parser = list_parser.tuple(0).unwrap();
        assert_eq!(tuple1_parser.stack.len(), 2);
        assert_eq!(tuple1_parser.i64(0).unwrap(), 1);
        assert_eq!(tuple1_parser.i64(1).unwrap(), 2);

        // Get second tuple from list
        let tuple2_parser = list_parser.tuple(1).unwrap();
        assert_eq!(tuple2_parser.stack.len(), 2);
        assert_eq!(tuple2_parser.i64(0).unwrap(), 3);
        assert_eq!(tuple2_parser.i64(1).unwrap(), 4);
    }

    #[test]
    fn test_cell_success_empty_cell() {
        let cell = Cell::default();
        let stack = vec![create_cell_entry(&cell)];
        let parser = TvmStackParser::new(stack);

        let result = parser.cell(0).unwrap();
        assert_eq!(result.repr_hash(), cell.repr_hash());
    }

    #[test]
    fn test_cell_success_with_data() {
        let mut builder = BuilderData::new();
        builder.append_u32(0xDEADBEEF).unwrap();
        builder.checked_append_reference(Cell::default()).unwrap();
        let cell = builder.into_cell().unwrap();
        let stack = vec![create_cell_entry(&cell)];
        let parser = TvmStackParser::new(stack);

        let result = parser.cell(0).unwrap();
        assert_eq!(result.repr_hash(), cell.repr_hash());
    }

    #[test]
    fn test_cell_success_multiple_cells() {
        let cell1 = Cell::default();
        let mut builder = BuilderData::new();
        builder.append_u32(0x12345678).unwrap();
        let cell2 = builder.into_cell().unwrap();

        let stack = vec![create_cell_entry(&cell1), create_cell_entry(&cell2)];
        let parser = TvmStackParser::new(stack);

        let result1 = parser.cell(0).unwrap();
        let result2 = parser.cell(1).unwrap();
        assert_eq!(result1.repr_hash(), cell1.repr_hash());
        assert_eq!(result2.repr_hash(), cell2.repr_hash());
    }

    #[test]
    fn test_cell_opt_reads_a_null_in_either_form_and_nothing_else_as_none() {
        let cell = BuilderData::new().into_cell().expect("cell");
        let parser = TvmStackParser::new(vec![
            create_cell_entry(&cell),
            create_list_entry(vec![]),
            StackEntry::Tvm_StackEntryUnsupported,
            create_list_entry(vec![create_number_entry("1")]),
            create_number_entry("0"),
        ]);
        assert_eq!(parser.cell_opt(0).expect("cell"), Some(cell));
        assert_eq!(parser.cell_opt(1).expect("empty list"), None);
        assert_eq!(parser.cell_opt(2).expect("unsupported"), None);
        // A list with elements and a number are neither a cell nor a null.
        for index in [3, 4] {
            let refused = parser.cell_opt(index).expect_err("not a cell");
            assert!(refused.to_string().contains("stack entry is not a cell"), "{refused}");
        }
        // A required cell is still required.
        assert!(parser.cell(1).is_err());
    }

    #[test]
    fn test_cell_error_index_out_of_bounds() {
        let cell = Cell::default();
        let stack = vec![create_cell_entry(&cell)];
        let parser = TvmStackParser::new(stack);

        let result = parser.cell(1);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("stack index out of bounds"));
    }

    #[test]
    fn test_cell_error_not_cell_number() {
        let stack = vec![create_number_entry("123")];
        let parser = TvmStackParser::new(stack);

        let result = parser.cell(0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("stack entry is not a cell"));
    }

    #[test]
    fn test_cell_error_not_cell_list() {
        let stack = vec![create_list_entry(vec![])];
        let parser = TvmStackParser::new(stack);

        let result = parser.cell(0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("stack entry is not a cell"));
    }

    #[test]
    fn test_cell_error_not_cell_tuple() {
        let stack = vec![create_tuple_entry(vec![])];
        let parser = TvmStackParser::new(stack);

        let result = parser.cell(0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("stack entry is not a cell"));
    }

    #[test]
    fn test_cell_error_invalid_boc() {
        let invalid_cell_entry = StackEntry::Tvm_StackEntryCell(StackEntryCell {
            cell: cell::Cell { bytes: vec![0xFF, 0xFF, 0xFF] },
        });
        let stack = vec![invalid_cell_entry];
        let parser = TvmStackParser::new(stack);

        let result = parser.cell(0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("invalid boc"));
    }

    #[test]
    fn test_cell_error_empty_boc() {
        let empty_cell_entry =
            StackEntry::Tvm_StackEntryCell(StackEntryCell { cell: cell::Cell { bytes: vec![] } });
        let stack = vec![empty_cell_entry];
        let parser = TvmStackParser::new(stack);

        let result = parser.cell(0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("invalid boc"));
    }
}
