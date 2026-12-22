// Copyright (c) 2018, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Universal Permissive License (UPL) Version 1.0 as shown at http://oss.oracle.com/licenses/upl.

//! ADS evaluator, discover, and diagnose async traits mirroring `api/ads/interface.go`.

use std::sync::Arc;

use async_trait::async_trait;

use crate::ads::reason::Reason;
use crate::ads::types::{EvaluationResult, RequestContext};
use crate::error::{Result, SpeedleError};
use crate::gate::{Gate, GateProvider};
use crate::pms::Permission;

/// Outcome of `is_allowed` or `discover`, preserving `(allowed, reason, err)` semantics
/// from Go `api/ads/interface.go`.
#[derive(Debug)]
pub struct Decision {
    pub allowed: bool,
    pub reason: Reason,
    pub error: Option<SpeedleError>,
}

impl Decision {
    pub fn allow(reason: Reason) -> Self {
        Self {
            allowed: true,
            reason,
            error: None,
        }
    }

    pub fn deny(reason: Reason) -> Self {
        Self {
            allowed: false,
            reason,
            error: None,
        }
    }

    pub fn with_error(allowed: bool, reason: Reason, error: SpeedleError) -> Self {
        Self {
            allowed,
            reason,
            error: Some(error),
        }
    }

    pub fn discover(error: Option<SpeedleError>) -> Self {
        Self {
            allowed: true,
            reason: Reason::DiscoverMode,
            error,
        }
    }
}

impl From<Decision> for (bool, Reason, Option<SpeedleError>) {
    fn from(d: Decision) -> Self {
        (d.allowed, d.reason, d.error)
    }
}

#[async_trait]
pub trait Discover: Send + Sync {
    /// Always returns `allowed = true` with [`Reason::DiscoverMode`] in Resource Discovery Mode.
    async fn discover(&self, ctx: &RequestContext) -> Decision;
}

#[async_trait]
pub trait Diagnose: Send + Sync {
    /// Returns all policies and role policies evaluated for a request.
    async fn diagnose(&self, ctx: &RequestContext) -> Result<EvaluationResult>;
}

#[async_trait]
pub trait PolicyEvaluator: Discover + Diagnose + Send + Sync {
    /// Evaluates whether the subject is granted access to the resource and action in `ctx`.
    async fn is_allowed(&self, ctx: &RequestContext) -> Decision;

    /// Returns all granted roles for the subject in `ctx`.
    async fn get_all_granted_roles(&self, ctx: &RequestContext) -> Result<Vec<String>>;

    /// Returns all granted permissions for the subject in `ctx`.
    async fn get_all_granted_permissions(&self, ctx: &RequestContext) -> Result<Vec<Permission>>;

    /// Reloads cached policy data from the backing store.
    async fn refresh(&self) -> Result<()>;

    /// Optional gate provider directly configured on this evaluator.
    fn as_gate_provider(&self) -> Option<&dyn GateProvider> {
        None
    }

    /// Optional gate exposed by the evaluator's backing distribution store.
    fn distribution_store_gate(&self) -> Option<Arc<dyn Gate>> {
        None
    }
}
