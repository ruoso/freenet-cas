//! Contract entry points shared by the three control contracts.

use freenet_stdlib::prelude::*;

use crate::{from_canonical, to_canonical, ControlState, Error};

type ContractResult<T> = Result<T, ContractError>;

fn invalid(e: Error) -> ContractError {
    ContractError::InvalidUpdateWithInfo {
        reason: e.to_string(),
    }
}

fn decode_verified<S: ControlState>(bytes: &[u8], params: &S::Params) -> crate::Result<S> {
    let state: S = from_canonical(bytes)?;
    state.verify(params)?;
    Ok(state)
}

pub fn validate_state<S: ControlState>(
    params: Parameters<'static>,
    state: State<'static>,
) -> ContractResult<ValidateResult> {
    let params = S::parse_params(params.as_ref()).map_err(invalid)?;
    decode_verified::<S>(state.as_ref(), &params).map_err(invalid)?;
    Ok(ValidateResult::Valid)
}

pub fn update_state<S: ControlState>(
    params: Parameters<'static>,
    state: State<'static>,
    data: Vec<UpdateData<'static>>,
) -> ContractResult<UpdateModification<'static>> {
    let params = S::parse_params(params.as_ref()).map_err(invalid)?;
    // The host validated the current state when it stored it.
    let mut merged: S = from_canonical(state.as_ref()).map_err(invalid)?;
    let mut apply = |bytes: &[u8]| -> ContractResult<()> {
        let incoming = decode_verified::<S>(bytes, &params).map_err(invalid)?;
        merged = merged.clone().merge(incoming);
        Ok(())
    };
    for update in data {
        match update {
            UpdateData::State(s) => apply(s.as_ref())?,
            // Our own "nothing to send"; see `get_state_delta`.
            UpdateData::Delta(d) if d.as_ref().is_empty() => {}
            UpdateData::Delta(d) => apply(d.as_ref())?,
            UpdateData::StateAndDelta { state, delta } => {
                apply(state.as_ref())?;
                if !delta.as_ref().is_empty() {
                    apply(delta.as_ref())?;
                }
            }
            _ => return Err(ContractError::InvalidUpdate),
        }
    }
    Ok(UpdateModification::valid(State::from(to_canonical(
        &merged,
    ))))
}

pub fn summarize_state<S: ControlState>(
    state: State<'static>,
) -> ContractResult<StateSummary<'static>> {
    let state: S = from_canonical(state.as_ref()).map_err(invalid)?;
    Ok(StateSummary::from(to_canonical(&state.summarize())))
}

pub fn get_state_delta<S: ControlState>(
    state: State<'static>,
    summary: StateSummary<'static>,
) -> ContractResult<StateDelta<'static>> {
    // An empty summary is a peer that holds nothing yet.
    if summary.as_ref().is_empty() {
        return Ok(StateDelta::from(state.as_ref().to_vec()));
    }
    let state: S = from_canonical(state.as_ref()).map_err(invalid)?;
    let theirs: S::Summary = from_canonical(summary.as_ref()).map_err(invalid)?;
    // Freenet reads an empty delta as "already converged".
    let delta = state.delta(&theirs).map(|d| to_canonical(&d));
    Ok(StateDelta::from(delta.unwrap_or_default()))
}
