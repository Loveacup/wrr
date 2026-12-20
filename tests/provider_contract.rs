use async_trait::async_trait;
use serde_json::json;
use wrr::provider::{dynamic_channel_labels, Provider, ProviderRequest, ProviderResponse};

struct AddedProvider {
    labels: [wrr::provider::ChannelLabel; 4],
}

#[async_trait]
impl Provider for AddedProvider {
    fn id(&self) -> &str {
        "contract-fixture"
    }
    fn labels(&self) -> &[wrr::provider::ChannelLabel] {
        &self.labels
    }
    async fn query(
        &self,
        request: ProviderRequest,
    ) -> anyhow::Result<ProviderResponse<serde_json::Value>> {
        Ok(ProviderResponse {
            value: json!({"query": request.query}),
            label: request.label,
            latency_ms: 0,
            cost_usd: 0.0,
        })
    }
}

#[tokio::test]
async fn adding_a_provider_requires_only_contract_file() {
    let provider = AddedProvider {
        labels: dynamic_channel_labels("contract-fixture", "search"),
    };
    let response = provider
        .query(ProviderRequest {
            query: "offline".into(),
            max_results: 1,
            label: provider.labels()[2].clone(),
        })
        .await
        .unwrap();
    assert_eq!(provider.id(), "contract-fixture");
    assert_eq!(response.value["query"], "offline");
}

#[test]
fn openalex_429_policy_is_bounded_without_network() {
    let (retries, backoff_ms) = wrr::sources::academic::openalex_retry_policy();
    assert_eq!(retries, 1);
    assert!(backoff_ms > 0 && backoff_ms <= 1000);
}
