use super::*;
const FRAME: usize = 65536;
const FRAMES: usize = 16;
const VERSION: &str = "2025-06-18";

// A session is owned by a single invocation and is never pooled, even within a subject.
struct Session<'a> {
    subject: &'a str,
    token: Option<String>,
}
impl Session<'_> {
    fn header(&self, subject: &str) -> Result<Option<&str>> {
        ensure!(
            !subject.is_empty() && self.subject == subject,
            "session_scope"
        );
        Ok(self.token.as_deref())
    }
}
fn rpc(data: &[u8], id: u64) -> Result<Value> {
    wall(data, 200)?;
    ensure!(data.len() <= FRAME, "frame_size");
    let frame: Value = serde_json::from_slice(data)?;
    wall(&serde_json::to_vec(&frame)?, 200)?;
    ensure!(
        frame["jsonrpc"] == "2.0"
            && frame["id"] == id
            && frame.get("error").is_none()
            && frame.get("method").is_none()
            && frame["result"].is_object()
            && frame["result"]["isError"] != true,
        "invalid_rpc"
    );
    Ok(frame["result"].clone())
}
fn events(data: &[u8], id: u64) -> Result<Option<Value>> {
    wall(data, 200)?;
    let normalized = String::from_utf8_lossy(data).replace("\r\n", "\n");
    let mut parts = normalized.split("\n\n").peekable();
    let mut result = None;
    for count in 0.. {
        let Some(frame) = parts.next() else { break };
        ensure!(frame.len() <= FRAME, "frame_size");
        if parts.peek().is_none() {
            break;
        }
        ensure!(count < FRAMES, "frame_count");
        let mut fields = Vec::new();
        for line in frame.lines() {
            if let Some(s) = line.strip_prefix("data:") {
                fields.push(s.trim_start());
            } else {
                ensure!(
                    line.starts_with(':') || line == "event: message" || line.starts_with("id:"),
                    "unsupported_event"
                );
            }
        }
        if !fields.is_empty() {
            ensure!(result.is_none(), "duplicate_response");
            result = Some(rpc(fields.join("\n").as_bytes(), id)?);
        }
    }
    Ok(result)
}
impl Connector {
    pub(super) async fn http(
        &self,
        url: Url,
        body: Option<Value>,
        session: Option<&str>,
    ) -> Result<(Value, Option<String>)> {
        let mut attempt = None;
        let mut response = crate::public_egress::connector(url, body.as_ref(), session, || {
            attempt = Some(self.send()?);
            Ok(())
        })
        .await
        .map_err(|e| {
            if e.is::<web_extract::CaptchaRequiredError>() {
                e
            } else {
                anyhow!("connector_transport")
            }
        })?;
        let status = response.status();
        wall(&[], status.as_u16())?;
        if response
            .headers()
            .get("cf-mitigated")
            .is_some_and(|v| v == "challenge")
        {
            wall(b"captcha", 200)?;
        }
        let token = response
            .headers()
            .get("mcp-session-id")
            .map(|h| h.to_str().map(String::from))
            .transpose()?;
        ensure!(
            token.as_ref().is_none_or(|s| !s.is_empty()
                && s.len() <= 256
                && s.bytes().all(|b| b.is_ascii_graphic())),
            "invalid_session"
        );
        let sse = response
            .headers()
            .get("content-type")
            .and_then(|x| x.to_str().ok())
            .is_some_and(|s| s.split(';').next() == Some("text/event-stream"));
        let id = body.as_ref().and_then(|v| v["id"].as_u64());
        let mut data = Vec::new();
        let mut event = None;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| anyhow!("response_read"))?
        {
            let start = data.len().saturating_sub(1024);
            data.extend_from_slice(&chunk);
            wall(&data[start..], status.as_u16())?;
            ensure!(data.len() <= MAX_BYTES, "response_limit");
            if let Some(id) = id {
                if sse {
                    event = events(&data, id)?;
                    if event.is_some() {
                        break;
                    }
                } else {
                    ensure!(data.len() <= FRAME, "frame_size");
                }
            }
        }
        wall(&data, status.as_u16())?;
        attempt
            .ok_or_else(|| anyhow!("missing_attempt"))?
            .settle()?;
        ensure!(!status.is_redirection(), "redirect_blocked");
        ensure!(status.is_success(), "http_failure");
        let result = match (body, id) {
            (None, _) => serde_json::from_slice(&data)?,
            (Some(_), None) => {
                ensure!(
                    status.as_u16() == 202 && data.is_empty(),
                    "invalid_notification_ack"
                );
                Value::Null
            }
            (_, Some(id)) => match event {
                Some(v) => v,
                None => rpc(&data, id)?,
            },
        };
        Ok((result, token))
    }
    pub(super) async fn mcp(
        &self,
        subject: &str,
        url: Url,
        tool: &str,
        q: &str,
        n: usize,
    ) -> Result<Value> {
        let (init,token)=self.http(url.clone(),Some(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":VERSION,"capabilities":{},"clientInfo":{"name":"wrr","version":"0.4"}}})),None).await?;
        ensure!(
            init["protocolVersion"] == VERSION && init["capabilities"]["tools"].is_object(),
            "invalid_handshake"
        );
        let session = Session { subject, token };
        self.http(
            url.clone(),
            Some(json!({"jsonrpc":"2.0","method":"notifications/initialized"})),
            session.header(&self.check()?.auth.subject_id)?,
        )
        .await?;
        let call = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":tool,"arguments":{"query":q,"limit":n}}});
        let (out, _) = self
            .http(
                url,
                Some(call),
                session.header(&self.check()?.auth.subject_id)?,
            )
            .await?;
        inspect(&out, 0)?;
        ensure!(out["structuredContent"].is_object(), "missing_result");
        Ok(out["structuredContent"].clone())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frames_are_bounded_and_subject_scoped() {
        let s = Session {
            subject: "a",
            token: Some("first".into()),
        };
        assert!(s.header("b").is_err());
        assert_eq!(s.header("a").unwrap(), Some("first"));
        let data = b"data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\r\n\r\n";
        assert!(events(data, 2).unwrap().is_some());
        assert!(events(data, 3).is_err());
        assert!(events(&vec![b'x'; FRAME + 1], 2).is_err());
        assert!(events(&b": beat\n\n".repeat(FRAMES + 1), 2).is_err());
        assert!(events(b"data: captcha\n\n", 2)
            .unwrap_err()
            .is::<web_extract::CaptchaRequiredError>());
        assert!(rpc(
            br#"{"id":2,"jsonrpc":"2.0","result":{},"method":"tools/list"}"#,
            2
        )
        .is_err());
    }
}
