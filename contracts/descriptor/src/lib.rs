//! Provider descriptor: who a provider is and where its contracts live.
//!
//! The rules live in `freenet_cas_types::DescriptorV1`.

use freenet_cas_types::{contract, DescriptorV1};
use freenet_stdlib::prelude::*;

struct Contract;

#[contract]
impl ContractInterface for Contract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        contract::validate_state::<DescriptorV1>(parameters, state)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        contract::update_state::<DescriptorV1>(parameters, state, data)
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        contract::summarize_state::<DescriptorV1>(state)
    }

    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        contract::get_state_delta::<DescriptorV1>(state, summary)
    }
}
