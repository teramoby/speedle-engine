// Copyright (c) 2018, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Universal Permissive License (UPL) Version 1.0 as shown at http://oss.oracle.com/licenses/upl.

//! Principal encoding and parsing utilities mirroring `pkg/subjectutils/`.

use crate::ads::Principal;

/// Encodes a [`Principal`] as `[idd=<IDD>:]<Type>:<Name>`.
pub fn encode_principal(principal: &Principal) -> String {
    if !principal.idd.is_empty() {
        format!(
            "idd={}:{}:{}",
            principal.idd, principal.principal_type, principal.name
        )
    } else {
        format!("{}:{}", principal.principal_type, principal.name)
    }
}

/// Decodes an encoded principal string `[idd=<IDD>:]<Type>:<Name>`.
pub fn decode_principal(encoded: &str) -> Option<Principal> {
    if let Some(rest) = encoded.strip_prefix("idd=") {
        let (idd, rest) = rest.split_once(':')?;
        let (principal_type, name) = rest.split_once(':')?;
        Some(Principal {
            principal_type: principal_type.to_string(),
            name: name.to_string(),
            idd: idd.to_string(),
        })
    } else {
        let (principal_type, name) = encoded.split_once(':')?;
        Some(Principal {
            principal_type: principal_type.to_string(),
            name: name.to_string(),
            idd: String::new(),
        })
    }
}
