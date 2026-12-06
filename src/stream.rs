use crate::proto::connect::{ClientIdentity, StreamAuthorizationProof};
use quinn::{RecvStream, SendStream};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct SwiishStream {
    send: SendStream,
    recv: RecvStream,
    proof: Option<StreamAuthorizationProof>,
}

impl SwiishStream {
    pub fn new(send: SendStream, recv: RecvStream) -> Self {
        Self::with_proof(send, recv, None)
    }

    pub fn with_proof(
        send: SendStream,
        recv: RecvStream,
        proof: Option<StreamAuthorizationProof>,
    ) -> Self {
        Self { send, recv, proof }
    }

    pub fn proof(&self) -> Option<&StreamAuthorizationProof> {
        self.proof.as_ref()
    }

    pub fn client_identity(&self) -> Option<&ClientIdentity> {
        self.proof.as_ref().and_then(|p| p.client.as_ref())
    }

    pub fn client_claim(&self, key: &str) -> Option<&str> {
        self.client_identity()
            .and_then(|c| c.claims.get(key))
            .map(String::as_str)
    }

    pub fn split(self) -> (SendStream, RecvStream) {
        (self.send, self.recv)
    }

    pub async fn read_frame(&mut self) -> Result<(crate::framing::AmpHeader, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
        crate::framing::read_raw_frame(&mut self.recv).await
    }

    pub async fn write_frame(&mut self, data: &[u8]) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        crate::framing::write_raw_frame(&mut self.send, data).await
    }
}

impl AsyncRead for SwiishStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.recv)
            .poll_read(cx, buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
    }
}

impl AsyncWrite for SwiishStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_flush(cx)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
    }
}
