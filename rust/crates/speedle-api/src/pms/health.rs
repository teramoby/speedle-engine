// Copyright (c) 2018, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Universal Permissive License (UPL) Version 1.0 as shown at http://oss.oracle.com/licenses/upl.

//! Store health check trait mirroring `api/pms/health.go`.

use async_trait::async_trait;

use crate::error::Result;

/// Checks whether the authoritative policy store can still be read.
#[async_trait]
pub trait StoreHealthChecker: Send + Sync {
    async fn check_health(&self) -> Result<()>;
}
