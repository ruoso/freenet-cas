//! Requests to a Freenet node over its WebSocket API.

use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use freenet_cas_types::{from_canonical, to_canonical, ControlState};
use freenet_stdlib::{
    client_api::{ClientError, ContractRequest, ContractResponse, ErrorKind, HostResponse, WebApi},
    prelude::*,
};
use tokio::time::{timeout, timeout_at, Instant};

pub const DEFAULT_URL: &str = "ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native";

/// One connection, used for one request at a time.
///
/// Responses carry no request ID, so after a request times out its late reply
/// could be taken for the next one's. A timeout therefore closes the
/// connection, and the next request opens a new one. That also ends every
/// subscription made on it.
pub struct Node {
    url: String,
    timeout: Duration,
    api: Option<WebApi>,
}

impl Node {
    pub fn new(url: impl Into<String>, timeout: Duration) -> Self {
        Self {
            url: url.into(),
            timeout,
            api: None,
        }
    }

    /// Send a request and return the first response `accept` recognises.
    /// The outer error is a broken connection, the inner one the node's answer.
    async fn request<T>(
        &mut self,
        request: ContractRequest<'static>,
        mut accept: impl FnMut(ContractResponse) -> Option<T>,
    ) -> Result<Result<T, ClientError>> {
        let deadline = Instant::now() + self.timeout;
        // Taken out, and put back only on a clean finish.
        let mut api = match self.api.take() {
            Some(api) => api,
            None => {
                let (socket, _) = timeout_at(deadline, tokio_tungstenite::connect_async(&self.url))
                    .await
                    .map_err(|_| anyhow!("timed out"))
                    .and_then(|r| Ok(r?))
                    .with_context(|| format!("connecting to the Freenet node at {}", self.url))?;
                WebApi::start(socket)
            }
        };
        api.send(request.into())
            .await
            .map_err(|e| anyhow!("sending to the Freenet node: {e}"))?;
        loop {
            let response = timeout_at(deadline, api.recv())
                .await
                .map_err(|_| anyhow!("no answer from the Freenet node in {:?}", self.timeout))?;
            let answer = match response {
                Ok(HostResponse::ContractResponse(response)) => accept(response).map(Ok),
                Ok(_) => None,
                Err(e) if is_connection_error(&e) => {
                    return Err(anyhow!("lost the connection to the Freenet node: {e}"))
                }
                Err(e) => Some(Err(e)),
            };
            if let Some(answer) = answer {
                self.api = Some(api);
                return Ok(answer);
            }
        }
    }

    /// PUT a state. If the contract already exists, the node merges the two.
    pub async fn put(
        &mut self,
        contract: ContractContainer,
        state: Vec<u8>,
        subscribe: bool,
    ) -> Result<()> {
        let id = *contract.key().id();
        let request = ContractRequest::Put {
            contract,
            state: WrappedState::new(state),
            related_contracts: RelatedContracts::default(),
            subscribe,
            blocking_subscribe: false,
        };
        self.request(request, |response| match response {
            // A PUT merged into an existing contract is answered as an update.
            ContractResponse::PutResponse { key }
            | ContractResponse::UpdateResponse { key, .. }
                if *key.id() == id =>
            {
                Some(())
            }
            _ => None,
        })
        .await?
        .with_context(|| format!("PUT {id}"))
    }

    /// GET a state, or `None` if the node cannot find it.
    pub async fn get(&mut self, key: &ContractKey, subscribe: bool) -> Result<Option<Vec<u8>>> {
        let id = *key.id();
        let request = ContractRequest::Get {
            key: id,
            // The local node needs the code to host the contract.
            return_contract_code: true,
            subscribe,
            blocking_subscribe: false,
        };
        let answer = self
            .request(request, |response| match response {
                ContractResponse::GetResponse { key, state, .. } if *key.id() == id => {
                    Some(Some(state.as_ref().to_vec()))
                }
                ContractResponse::NotFound { instance_id } if instance_id == id => Some(None),
                _ => None,
            })
            .await?;
        // Nodes also report a miss as a request or operation error, in wording
        // that varies. The caller's remedy is the same: try elsewhere or later.
        Ok(answer.unwrap_or_else(|e| {
            tracing::debug!("GET {id}: {e}");
            None
        }))
    }

    /// Send a delta to an existing contract.
    pub async fn update(&mut self, key: ContractKey, delta: Vec<u8>) -> Result<()> {
        let request = ContractRequest::Update {
            key,
            data: UpdateData::Delta(StateDelta::from(delta)),
        };
        self.request(request, |response| match response {
            ContractResponse::UpdateResponse { key: k, .. } if k.id() == key.id() => Some(()),
            _ => None,
        })
        .await?
        .with_context(|| format!("UPDATE {}", key.id()))
    }

    /// GET a control contract's state and check it.
    pub async fn get_control<S: ControlState>(
        &mut self,
        key: &ContractKey,
        params: &[u8],
        subscribe: bool,
    ) -> Result<Option<S>> {
        let Some(bytes) = self.get(key, subscribe).await? else {
            return Ok(None);
        };
        let state: S = from_canonical(&bytes)?;
        state.verify(&S::parse_params(params)?)?;
        Ok(Some(state))
    }

    /// Send a partial state to a control contract.
    pub async fn update_control<S: ControlState>(
        &mut self,
        key: ContractKey,
        delta: &S,
    ) -> Result<()> {
        self.update(key, to_canonical(delta)).await
    }

    /// Wait up to `limit`, or until a subscribed contract changes.
    pub async fn wait_for_change(&mut self, limit: Duration) -> Result<()> {
        let Some(api) = &mut self.api else {
            tokio::time::sleep(limit).await;
            return Ok(());
        };
        match timeout(limit, api.recv()).await {
            Ok(Err(e)) if is_connection_error(&e) => {
                self.api = None;
                bail!("lost the connection to the Freenet node: {e}")
            }
            // Timing out can lose a notification. That is harmless: the caller
            // reads the state again either way.
            _ => Ok(()),
        }
    }
}

fn is_connection_error(e: &ClientError) -> bool {
    matches!(
        e.kind(),
        ErrorKind::ChannelClosed
            | ErrorKind::Disconnect
            | ErrorKind::NodeUnavailable
            | ErrorKind::TransportProtocolDisconnect
            | ErrorKind::Shutdown
    )
}
