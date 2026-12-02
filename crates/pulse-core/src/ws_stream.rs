use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_util::{Sink, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

/// Adapts any `tokio_tungstenite::WebSocketStream` (or split/boxed WS) into a byte-stream
/// implementing `AsyncRead + AsyncWrite`, matching design.md §4.1:
/// protocol framing is completely self-describing and independent of WebSocket message boundaries.
pub struct WsByteStream<S> {
    inner: S,
    read_buf: VecDeque<u8>,
    eof: bool,
    pending_pong: Option<Vec<u8>>,
}

impl<S> WsByteStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            read_buf: VecDeque::with_capacity(4096),
            eof: false,
            pending_pong: None,
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

fn ws_err_to_io(e: WsError) -> io::Error {
    match e {
        WsError::Io(io_e) => io_e,
        WsError::ConnectionClosed | WsError::AlreadyClosed => {
            io::Error::new(io::ErrorKind::UnexpectedEof, e.to_string())
        }
        other => io::Error::new(io::ErrorKind::Other, other.to_string()),
    }
}

impl<S> AsyncRead for WsByteStream<S>
where
    S: Stream<Item = std::result::Result<Message, WsError>>
        + Sink<Message, Error = WsError>
        + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Flush any pending Pong opportunistically
        if let Some(pong_data) = self.pending_pong.take() {
            match Pin::new(&mut self.inner).poll_ready(cx) {
                Poll::Ready(Ok(())) => {
                    let _ = Pin::new(&mut self.inner).start_send(Message::Pong(pong_data.into()));
                    let _ = Pin::new(&mut self.inner).poll_flush(cx);
                }
                Poll::Pending => {
                    self.pending_pong = Some(pong_data);
                }
                Poll::Ready(Err(_)) => {}
            }
        }

        if !self.read_buf.is_empty() {
            let (s1, _) = self.read_buf.as_slices();
            let to_copy = s1.len().min(buf.remaining());
            buf.put_slice(&s1[..to_copy]);
            self.read_buf.drain(..to_copy);
            return Poll::Ready(Ok(()));
        }

        if self.eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(WsError::ConnectionClosed)))
                | Poll::Ready(Some(Err(WsError::AlreadyClosed))) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(ws_err_to_io(e))),
                Poll::Ready(Some(Ok(msg))) => match msg {
                    Message::Binary(data) => {
                        if data.is_empty() {
                            continue;
                        }
                        let to_copy = data.len().min(buf.remaining());
                        buf.put_slice(&data[..to_copy]);
                        if to_copy < data.len() {
                            self.read_buf.extend(&data[to_copy..]);
                        }
                        return Poll::Ready(Ok(()));
                    }
                    Message::Close(_) => {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    Message::Ping(p) => {
                        self.pending_pong = Some(p.to_vec());
                        if let Poll::Ready(Ok(())) = Pin::new(&mut self.inner).poll_ready(cx) {
                            if let Some(d) = self.pending_pong.take() {
                                let _ = Pin::new(&mut self.inner)
                                    .start_send(Message::Pong(d.into()));
                                let _ = Pin::new(&mut self.inner).poll_flush(cx);
                            }
                        }
                        continue;
                    }
                    Message::Pong(_) | Message::Frame(_) => continue,
                    Message::Text(t) => {
                        let data = t.as_bytes();
                        if data.is_empty() {
                            continue;
                        }
                        let to_copy = data.len().min(buf.remaining());
                        buf.put_slice(&data[..to_copy]);
                        if to_copy < data.len() {
                            self.read_buf.extend(&data[to_copy..]);
                        }
                        return Poll::Ready(Ok(()));
                    }
                },
            }
        }
    }
}

impl<S> AsyncWrite for WsByteStream<S>
where
    S: Sink<Message, Error = WsError> + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match Pin::new(&mut self.inner).poll_ready(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(ws_err_to_io(e))),
            Poll::Ready(Ok(())) => {
                let msg = Message::Binary(buf.to_vec().into());
                match Pin::new(&mut self.inner).start_send(msg) {
                    Ok(()) => Poll::Ready(Ok(buf.len())),
                    Err(e) => Poll::Ready(Err(ws_err_to_io(e))),
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(ws_err_to_io(e))),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.inner).poll_close(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(WsError::ConnectionClosed))
            | Poll::Ready(Err(WsError::AlreadyClosed)) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(ws_err_to_io(e))),
        }
    }
}
