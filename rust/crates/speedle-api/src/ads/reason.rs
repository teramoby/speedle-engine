// Copyright (c) 2018, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Universal Permissive License (UPL) Version 1.0 as shown at http://oss.oracle.com/licenses/upl.

//! Evaluation decision reason codes mirroring `api/ads/types.go`.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Reason for an authorization evaluation result (`0..=6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[repr(i32)]
pub enum Reason {
    #[default]
    GrantPolicyFound = 0,
    DenyPolicyFound = 1,
    ServiceNotFound = 2,
    NoApplicablePolicies = 3,
    ErrorInEvaluation = 4,
    DiscoverMode = 5,
    ReasonNotAvailable = 6,
}

impl Reason {
    /// Returns the English name matching Go `Reason.String()`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GrantPolicyFound => "GRANT_POLICY_FOUND",
            Self::DenyPolicyFound => "DENY_POLICY_FOUND",
            Self::ServiceNotFound => "SERVICE_NOT_FOUND",
            Self::NoApplicablePolicies => "NO_APPLICABLE_POLICIES",
            Self::ErrorInEvaluation => "ERROR_IN_EVALUATION",
            Self::DiscoverMode => "DISCOVER_MODE",
            Self::ReasonNotAvailable => "REASON_NOT_AVAILABLE",
        }
    }

    /// Returns the numeric code (`0..=6`).
    pub const fn code(self) -> i32 {
        self as i32
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl TryFrom<i32> for Reason {
    type Error = String;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::GrantPolicyFound),
            1 => Ok(Self::DenyPolicyFound),
            2 => Ok(Self::ServiceNotFound),
            3 => Ok(Self::NoApplicablePolicies),
            4 => Ok(Self::ErrorInEvaluation),
            5 => Ok(Self::DiscoverMode),
            6 => Ok(Self::ReasonNotAvailable),
            other => Err(format!("invalid Reason code {other}")),
        }
    }
}

impl FromStr for Reason {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "GRANT_POLICY_FOUND" => Ok(Self::GrantPolicyFound),
            "DENY_POLICY_FOUND" => Ok(Self::DenyPolicyFound),
            "SERVICE_NOT_FOUND" => Ok(Self::ServiceNotFound),
            "NO_APPLICABLE_POLICIES" => Ok(Self::NoApplicablePolicies),
            "ERROR_IN_EVALUATION" => Ok(Self::ErrorInEvaluation),
            "DISCOVER_MODE" => Ok(Self::DiscoverMode),
            "REASON_NOT_AVAILABLE" => Ok(Self::ReasonNotAvailable),
            other => Err(format!("invalid Reason name {other:?}")),
        }
    }
}

impl Serialize for Reason {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_i32(*self as i32)
    }
}

impl<'de> Deserialize<'de> for Reason {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ReasonVisitor;

        impl<'de> serde::de::Visitor<'de> for ReasonVisitor {
            type Value = Reason;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an integer (0..=6) or Reason name string")
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Reason, E> {
                let code = i32::try_from(value)
                    .map_err(|_| E::custom(format!("Reason out of range: {value}")))?;
                Reason::try_from(code).map_err(E::custom)
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Reason, E> {
                let code = i32::try_from(value)
                    .map_err(|_| E::custom(format!("Reason out of range: {value}")))?;
                Reason::try_from(code).map_err(E::custom)
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Reason, E> {
                Reason::from_str(value).map_err(E::custom)
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Reason, E> {
                Ok(Reason::GrantPolicyFound)
            }

            fn visit_none<E: serde::de::Error>(self) -> Result<Reason, E> {
                Ok(Reason::GrantPolicyFound)
            }
        }

        deserializer.deserialize_any(ReasonVisitor)
    }
}
