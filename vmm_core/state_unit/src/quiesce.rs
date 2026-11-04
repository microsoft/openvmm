// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Snapshot input gating: stopping host input before the snapshot vCPU
//! boundary, and resuming it when the VM continues past that boundary.

use super::StateRequest;
use super::StateTransitionError;
use super::StateUnits;
use super::check;
use super::state_change;
use futures::future::join_all;
use mesh::rpc::FailableRpc;

impl StateUnits {
    /// Stops host-input producers before establishing a snapshot vCPU boundary.
    ///
    /// Unlike [`Self::stop`], this does not change any unit's state, so the
    /// vCPUs may keep running through it: each unit only stops accepting new
    /// host input, such as console or network input, until
    /// [`Self::resume_input_after_save`].
    ///
    /// Sends the request to every unit, running or stopped, and waits for every
    /// unit, without a deadline: a unit that does not answer stalls the gate,
    /// and the log names it while it waits. Fails, once every unit has
    /// answered, if any reported an error or could not be reached; the units
    /// that did stop their input resume it with
    /// [`Self::resume_input_after_save`].
    ///
    /// As with the other transitions, drive the returned future to completion,
    /// since a unit that received the request changes its gate even if the
    /// future is dropped. This borrows the units exclusively, so that a quiesce
    /// and a resume cannot overlap and reach the units in different orders:
    ///
    /// ```compile_fail
    /// async fn overlap(units: &mut state_unit::StateUnits) {
    ///     let _ = futures::join!(
    ///         units.quiesce_input_for_save(),
    ///         units.resume_input_after_save(),
    ///     );
    /// }
    /// ```
    pub async fn quiesce_input_for_save(&mut self) -> Result<(), StateTransitionError> {
        self.change_input_gate("quiesce_input", StateRequest::QuiesceInput)
            .await
    }

    /// Resumes host-input producers before releasing a failed snapshot
    /// boundary.
    ///
    /// Sends the request to every unit and waits for every unit, without a
    /// deadline, as [`Self::quiesce_input_for_save`] does.
    pub async fn resume_input_after_save(&mut self) -> Result<(), StateTransitionError> {
        self.change_input_gate("resume_input", StateRequest::ResumeInput)
            .await
    }

    async fn change_input_gate(
        &mut self,
        op: &'static str,
        request: impl Copy + FnOnce(FailableRpc<(), ()>) -> StateRequest,
    ) -> Result<(), StateTransitionError> {
        let changes = {
            let inner = self.inner.lock();
            inner
                .units
                .values()
                .map(|unit| {
                    let name = unit.name.clone();
                    let change = state_change(name.clone(), unit, request, Some(()));
                    async move {
                        let result = match change.await {
                            Ok(Some(result)) => result.map_err(anyhow::Error::from),
                            Ok(None) => unreachable!("the request has an input"),
                            Err(err) => Err(err.into()),
                        };
                        (name, result)
                    }
                })
                .collect::<Vec<_>>()
        };
        check(op, join_all(changes).await)
    }
}
