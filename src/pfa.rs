// RGB schemas
//
// SPDX-License-Identifier: Apache-2.0
//
// Written in 2025 by
//     Zoe Faltibà <zoefaltiba@gmail.com>
//
// Copyright (C) 2025 LNP/BP Standards Association. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Permissioned Fungible Assets (PFA) schema.
//! (!) Not safe to use in a production environment!

use aluvm::isa::Instr;
use aluvm::library::{Lib, LibSite};
use amplify::confinement::Confined;
use rgbstd::contract::{
    AssignmentsFilter, ContractData, ContractError, ContractStateRead, FilteredContractState,
    FungibleAllocation, IssuerWrapper, SchemaWrapper,
};
use rgbstd::schema::{
    AssignmentDetails, FungibleType, GenesisSchema, GlobalDetails, GlobalStateSchema, Occurrences,
    OwnedStateSchema, Schema, TransitionSchema,
};
use rgbstd::stl::{
    rgb_unicode_ticker_stl, ContractTerms, Details, Name, StandardTypes, UnicodeTicker,
};
use rgbstd::validation::{Scripts, TypeLibs};
use rgbstd::vm::RgbIsa;
use rgbstd::{rgbasm, Amount, Precision, SchemaId, TransitionDetails};

use crate::{
    ERRNO_INVALID_SIGNATURE, ERRNO_ISSUED_MISMATCH, ERRNO_MISSING_PUBKEY, ERRNO_NON_EQUAL_IN_OUT,
    GS_DETAILS, GS_ISSUED_SUPPLY, GS_NAME, GS_PRECISION, GS_PUBKEY, GS_TERMS, GS_TICKER, OS_ASSET,
    TS_TRANSFER,
};

pub const PFA_SCHEMA_ID: SchemaId = SchemaId::from_array([
    0xe6, 0x52, 0xfb, 0x21, 0x0b, 0x02, 0xbd, 0xdb, 0x72, 0x7a, 0x87, 0x1f, 0x46, 0x9c, 0xf4, 0x5c,
    0x7e, 0xe3, 0xbc, 0x66, 0x9d, 0x47, 0x1a, 0xe9, 0x43, 0xb1, 0x8d, 0x24, 0xa4, 0x32, 0x93, 0xf3,
]);

pub(crate) fn pfa_lib_transition() -> Lib {
    let code = rgbasm! {
        // Checking that the sum of inputs is equal to the sum of outputs
        put     a8[0],ERRNO_NON_EQUAL_IN_OUT;  // set errno
        svs     OS_ASSET;  // verify sum
        test;  // check it didn't fail

        // Check transition signature
        put     a8[0],ERRNO_MISSING_PUBKEY;  // set errno
        put     a32[0],0;  // set a32[0] to 0
        ldc     GS_PUBKEY,a32[0],s16[0];  // get global pubkey
        put     a8[0],ERRNO_INVALID_SIGNATURE;  // set errno
        vts     s16[0];  // verify signature
        test;  // check it didn't fail
        ret;  // return execution flow
    };
    Lib::assemble::<Instr<RgbIsa<FilteredContractState>>>(&code)
        .expect("wrong non-inflatable asset script")
}

pub(crate) fn pfa_lib_genesis() -> Lib {
    let code = rgbasm! {
        // Check genesis assignments amount against reported amount of issued assets present in the
        // global state
        put     a8[0],ERRNO_ISSUED_MISMATCH;  // set errno
        put     a8[1],0;  // set a8[1] to 0
        put     a16[0],0;  // set a16[0] to 0
        ldg     GS_ISSUED_SUPPLY,a8[1],s16[0];  // get global issued supply
        extr    s16[0],a64[0],a16[0];  // extract 64 bits from the beginning of s16[0] into a64[0]
        sas     OS_ASSET;  // verify sum of outputs against a64[0] value
        test;  // check it didn't fail
        ret;  // return execution flow
    };
    Lib::assemble::<Instr<RgbIsa<FilteredContractState>>>(&code)
        .expect("wrong non-inflatable asset script")
}

fn pfa_standard_types() -> StandardTypes { StandardTypes::with(rgb_unicode_ticker_stl()) }

fn pfa_schema() -> Schema {
    let types = pfa_standard_types();

    let alu_lib_genesis = pfa_lib_genesis();
    let alu_id_genesis = alu_lib_genesis.id();

    let alu_lib_transition = pfa_lib_transition();
    let alu_id_transition = alu_lib_transition.id();

    Schema {
        ffv: zero!(),
        name: tn!("PermissionedFungibleAsset"),
        meta_types: none!(),
        global_types: tiny_bmap! {
            GS_TICKER => GlobalDetails {
                global_state_schema: GlobalStateSchema::once(types.get("RGBUnicodeTicker.UnicodeTicker")),
                name: fname!("ticker"),
            },
            GS_NAME => GlobalDetails {
                global_state_schema: GlobalStateSchema::once(types.get("RGBContract.Name")),
                name: fname!("name"),
            },
            GS_DETAILS => GlobalDetails {
                global_state_schema: GlobalStateSchema::once(types.get("RGBContract.Details")),
                name: fname!("details"),
            },
            GS_PRECISION => GlobalDetails {
                global_state_schema: GlobalStateSchema::once(types.get("RGBContract.Precision")),
                name: fname!("precision"),
            },
            GS_TERMS => GlobalDetails {
                global_state_schema: GlobalStateSchema::once(types.get("RGBContract.ContractTerms")),
                name: fname!("terms"),
            },
            GS_ISSUED_SUPPLY => GlobalDetails {
                global_state_schema: GlobalStateSchema::once(types.get("RGBContract.Amount")),
                name: fname!("issuedSupply"),
            },
            GS_PUBKEY => GlobalDetails {
                global_state_schema: GlobalStateSchema::once(types.get("Bitcoin.CompressedPk")),
                name: fname!("pubkey"),
            },
        },
        owned_types: tiny_bmap! {
            OS_ASSET => AssignmentDetails {
                owned_state_schema: OwnedStateSchema::Fungible(FungibleType::Unsigned64Bit),
                name: fname!("assetOwner"),
                default_transition: TS_TRANSFER,
            }
        },
        genesis: GenesisSchema {
            metadata: none!(),
            globals: tiny_bmap! {
                GS_TICKER => Occurrences::Once,
                GS_NAME => Occurrences::Once,
                GS_DETAILS => Occurrences::NoneOrOnce,
                GS_PRECISION => Occurrences::Once,
                GS_TERMS => Occurrences::Once,
                GS_ISSUED_SUPPLY => Occurrences::Once,
                GS_PUBKEY => Occurrences::Once,
            },
            assignments: tiny_bmap! {
                OS_ASSET => Occurrences::OnceOrMore,
            },
            validator: Some(LibSite::with(0, alu_id_genesis)),
        },
        transitions: tiny_bmap! {
            TS_TRANSFER => TransitionDetails {
                transition_schema: TransitionSchema {
                    metadata: none!(),
                    globals: none!(),
                    inputs: tiny_bmap! {
                        OS_ASSET => Occurrences::OnceOrMore
                    },
                    assignments: tiny_bmap! {
                        OS_ASSET => Occurrences::OnceOrMore
                    },
                    validator: Some(LibSite::with(0, alu_id_transition))
                },
                name: fname!("transfer"),
            }
        },
        default_assignment: Some(OS_ASSET),
    }
}

#[derive(Default)]
pub struct PermissionedFungibleAsset;

impl IssuerWrapper for PermissionedFungibleAsset {
    type Wrapper<S: ContractStateRead> = PfaWrapper<S>;

    fn schema() -> Schema { pfa_schema() }

    fn libs() -> TypeLibs { pfa_standard_types().libs() }

    fn scripts() -> Scripts {
        let alu_lib_genesis = pfa_lib_genesis();
        let alu_id_genesis = alu_lib_genesis.id();

        let alu_lib_transition = pfa_lib_transition();
        let alu_id_transition = alu_lib_transition.id();

        Confined::from_checked(bmap! {
            alu_id_genesis => alu_lib_genesis,
            alu_id_transition => alu_lib_transition,
        })
    }
}

#[derive(Clone, Eq, PartialEq, Debug, From)]
pub struct PfaWrapper<S: ContractStateRead>(ContractData<S>);

impl<S: ContractStateRead> SchemaWrapper<S> for PfaWrapper<S> {
    fn with(data: ContractData<S>) -> Self {
        if data.schema().schema_id() != PFA_SCHEMA_ID {
            panic!("the provided schema is not PFA");
        }
        Self(data)
    }
}

impl<S: ContractStateRead> PfaWrapper<S> {
    pub fn ticker(&self) -> UnicodeTicker {
        let strict_val = &self
            .0
            .global("ticker")
            .next()
            .expect("PFA requires global state `ticker` to have at least one item");
        UnicodeTicker::from_strict_val_unchecked(strict_val)
    }

    pub fn name(&self) -> Name {
        let strict_val = &self
            .0
            .global("name")
            .next()
            .expect("PFA requires global state `name` to have at least one item");
        Name::from_strict_val_unchecked(strict_val)
    }

    pub fn details(&self) -> Option<Details> {
        self.0
            .global("details")
            .next()
            .map(|strict_val| Details::from_strict_val_unchecked(&strict_val))
    }

    pub fn precision(&self) -> Precision {
        let strict_val = &self
            .0
            .global("precision")
            .next()
            .expect("PFA requires global state `precision` to have at least one item");
        Precision::from_strict_val_unchecked(strict_val)
    }

    pub fn contract_terms(&self) -> ContractTerms {
        let strict_val = &self
            .0
            .global("terms")
            .next()
            .expect("PFA requires global state `terms` to have at least one item");
        ContractTerms::from_strict_val_unchecked(strict_val)
    }

    pub fn total_issued_supply(&self) -> Amount {
        self.0
            .global("issuedSupply")
            .map(|amount| Amount::from_strict_val_unchecked(&amount))
            .sum()
    }

    pub fn allocations<'c>(
        &'c self,
        filter: impl AssignmentsFilter + 'c,
    ) -> impl Iterator<Item = Result<FungibleAllocation, ContractError>> + 'c {
        self.0.fungible_raw(OS_ASSET, filter)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn schema_id() {
        let schema_id = pfa_schema().schema_id();
        eprintln!("{:#04x?}", schema_id.to_byte_array());
        assert_eq!(PFA_SCHEMA_ID, schema_id);
    }
}
