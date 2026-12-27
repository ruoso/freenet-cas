//! Inbox shard: pin and re-seed requests for a provider.
//!
//! The rules live in `freenet_cas_types::InboxState`.

use freenet_cas_types::{contract, InboxState};
use freenet_stdlib::prelude::*;

struct Contract;

#[contract]
impl ContractInterface for Contract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        contract::validate_state::<InboxState>(parameters, state)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        contract::update_state::<InboxState>(parameters, state, data)
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        contract::summarize_state::<InboxState>(state)
    }

    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        contract::get_state_delta::<InboxState>(state, summary)
    }
}
