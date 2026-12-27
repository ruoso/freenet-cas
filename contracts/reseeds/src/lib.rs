//! Re-seed queue shard: public requests to put a root back into the network.
//!
//! The rules live in `freenet_cas_types::ReseedsState`.

use freenet_cas_types::{contract, ReseedsState};
use freenet_stdlib::prelude::*;

struct Contract;

#[contract]
impl ContractInterface for Contract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        contract::validate_state::<ReseedsState>(parameters, state)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        contract::update_state::<ReseedsState>(parameters, state, data)
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        contract::summarize_state::<ReseedsState>(state)
    }

    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        contract::get_state_delta::<ReseedsState>(state, summary)
    }
}
