//! Holds one record signed by the key in the params. See
//! `freenet_cas_signed_record` for the rules.
//!
//! **Frozen.** The checked-in WASM is what counts. Rebuilding it, even from
//! this source, can give other bytes, and those would be another contract.

use freenet_cas_signed_record::{Error, Record};
use freenet_stdlib::prelude::*;

struct Contract;

fn invalid(e: Error) -> ContractError {
    ContractError::InvalidUpdateWithInfo {
        reason: e.to_string(),
    }
}

#[contract]
impl ContractInterface for Contract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        Record::verify(parameters.as_ref(), state.as_ref()).map_err(invalid)?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let mut incoming: Vec<&[u8]> = Vec::new();
        for update in &data {
            match update {
                UpdateData::State(s) => incoming.push(s.as_ref()),
                UpdateData::Delta(d) => incoming.push(d.as_ref()),
                UpdateData::StateAndDelta { state, delta } => {
                    incoming.push(state.as_ref());
                    incoming.push(delta.as_ref());
                }
                _ => return Err(ContractError::InvalidUpdate),
            }
        }
        let mut best = Record::trusted(state.as_ref()).map_err(invalid)?;
        // An empty delta means "nothing to send"; see `get_state_delta`.
        for bytes in incoming.into_iter().filter(|b| !b.is_empty()) {
            best = best.merge(Record::verify(parameters.as_ref(), bytes).map_err(invalid)?);
        }
        Ok(UpdateModification::valid(State::from(
            best.bytes().to_vec(),
        )))
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let record = Record::trusted(state.as_ref()).map_err(invalid)?;
        Ok(StateSummary::from(record.rank().to_vec()))
    }

    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let record = Record::trusted(state.as_ref()).map_err(invalid)?;
        // An empty summary, from a peer that holds nothing yet, sorts lowest.
        let newer = record.rank()[..] > *summary.as_ref();
        let delta = if newer { state.as_ref() } else { &[] };
        Ok(StateDelta::from(delta.to_vec()))
    }
}
