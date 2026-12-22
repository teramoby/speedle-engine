use crate::{recovery::guard, PolicyEvalImpl};
use speedle_api::{
    ads::{Decision, Discover, Reason, RequestContext},
    ErrorCode, SpeedleError,
};

#[async_trait::async_trait]
impl Discover for PolicyEvalImpl {
    async fn discover(&self, ctx: &RequestContext) -> Decision {
        guard(async {
            drop(self.ensure_available().await?);
            let store = self.distribution_store();
            let Some(manager) = store.and_then(|s| s.as_discover_manager()) else {
                let kind = store.map_or("memory", |s| s.store_type());
                return Ok(Decision::discover(Some(SpeedleError::new(
                    ErrorCode::DiscoverError,
                    format!("unsupported store type of discovery function:{kind}"),
                ))));
            };
            crate::assertion_attributes::check_depth(ctx)?;
            let mut request = ctx.clone();
            if let Some(s) = &mut request.subject {
                s.token.clear();
            }
            Ok(Decision::discover(
                manager.save_discover_request(&request).await.err(),
            ))
        })
        .await
        .unwrap_or_else(|err| Decision::with_error(false, Reason::ErrorInEvaluation, err))
    }
}
