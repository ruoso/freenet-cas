//! Outbox page: a provider's signed receipts for one account.
//!
//! The rules live in `freenet_cas_types::OutboxState`.

use freenet_cas_types::{contract, OutboxState};
use freenet_stdlib::prelude::*;

struct Contract;

#[contract]
impl ContractInterface for Contract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        contract::validate_state::<OutboxState>(parameters, state)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        contract::update_state::<OutboxState>(parameters, state, data)
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        contract::summarize_state::<OutboxState>(state)
    }

    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        contract::get_state_delta::<OutboxState>(state, summary)
    }
}
