// Copyright (c) 2018, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Universal Permissive License (UPL) Version 1.0 as shown at http://oss.oracle.com/licenses/upl.

//! Authorization Decision Service (ADS) domain types and traits mirroring `api/ads/`.

pub mod evaluation_result;
pub mod reason;
pub mod traits;
pub mod types;

pub use reason::Reason;
pub use traits::{Decision, Diagnose, Discover, PolicyEvaluator};
pub use types::{
    EvaluatedCondition, EvaluatedPolicy, EvaluatedRolePolicy, EvaluationResult, EvaluationStatus,
    Principal, RequestContext, Subject, BUILTIN_ATTR_REQUEST_ACTION, BUILTIN_ATTR_REQUEST_DAY,
    BUILTIN_ATTR_REQUEST_ENTITY, BUILTIN_ATTR_REQUEST_GROUPS, BUILTIN_ATTR_REQUEST_HOUR,
    BUILTIN_ATTR_REQUEST_MONTH, BUILTIN_ATTR_REQUEST_RESOURCE, BUILTIN_ATTR_REQUEST_TIME,
    BUILTIN_ATTR_REQUEST_USER, BUILTIN_ATTR_REQUEST_WEEKDAY, BUILTIN_ATTR_REQUEST_YEAR,
    BUILTIN_ROLE_ANONYMOUS, BUILTIN_ROLE_AUTHENTICATED, BUILTIN_ROLE_EVERYONE,
    EVALUATION_CONDITION_FAILED, EVALUATION_IGNORED, EVALUATION_TAKE_EFFECT, PRINCIPAL_TYPE_ENTITY,
    PRINCIPAL_TYPE_GROUP, PRINCIPAL_TYPE_ROLE, PRINCIPAL_TYPE_USER,
};
