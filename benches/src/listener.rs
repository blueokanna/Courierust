//! Loopback peers and cancellable listeners for benchmark processes.

use courierust::courierust_server::{Handler, Server, ServerConfig};
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use tokio::sync::oneshot;

/// Own the listener and its workers for exactly one measurement or interop case.
pub struct Peer {
    pub address: SocketAddr,
    stop: Option<Box<dyn FnOnce() -> io::Result<()>>>,
}

impl Peer {
    pub fn courierust(config: ServerConfig, handler: impl Handler) -> Self {
        let server = Server::bind_with_config("127.0.0.1:0", config).unwrap();
        let address = server.local_addr().unwrap();
        let handle = server.serve_background(handler).unwrap();
        Self {
            address,
            stop: Some(Box::new(move || {
                handle.stop();
                handle.join()
            })),
        }
    }

    /// Consume the entire upload before responding. Propagate read errors
    /// through hyper so a truncated upload cannot pass as an empty request.
    pub fn hyper<F>(http2: bool, respond: F) -> Self
    where
        F: Fn(&str, bytes::Bytes) -> bytes::Bytes + Clone + Send + Sync + 'static,
    {
        Self::hyper_peer(http2, None, respond)
    }

    /// Use a real HTTP/2 SETTINGS limit on all connections to a Hyper peer.
    pub fn hyper_with_stream_limit<F>(max_streams: u32, respond: F) -> Self
    where
        F: Fn(&str, bytes::Bytes) -> bytes::Bytes + Clone + Send + Sync + 'static,
    {
        Self::hyper_peer(true, Some(max_streams), respond)
    }

    fn hyper_peer<F>(http2: bool, max_streams: Option<u32>, respond: F) -> Self
    where
        F: Fn(&str, bytes::Bytes) -> bytes::Bytes + Clone + Send + Sync + 'static,
    {
        use http_body_util::{BodyExt, Full};
        use hyper::body::Incoming;
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use hyper_util::server::conn::auto::Builder;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, mut stopped) = oneshot::channel();
        let thread = std::thread::spawn(move || {
            runtime.block_on(async move {
                loop {
                    let (stream, _) = tokio::select! {
                        _ = &mut stopped => return Ok(()),
                        accepted = listener.accept() => accepted?,
                    };
                    stream.set_nodelay(true)?;
                    let respond = respond.clone();
                    let service = service_fn(move |request: hyper::Request<Incoming>| {
                        let respond = respond.clone();
                        async move {
                            let (head, body) = request.into_parts();
                            let received = body.collect().await?.to_bytes();
                            let response = respond(head.uri.path(), received);
                            Ok::<_, hyper::Error>(hyper::Response::new(Full::new(response)))
                        }
                    });
                    let builder = Builder::new(TokioExecutor::new());
                    let mut builder = if http2 {
                        builder.http2_only()
                    } else {
                        builder.http1_only()
                    };
                    if let Some(limit) = max_streams {
                        builder.http2().max_concurrent_streams(limit);
                    }
                    tokio::spawn(async move {
                        let _ = builder
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            })
        });
        Self {
            address,
            stop: Some(Box::new(move || {
                let _ = stop.send(());
                thread
                    .join()
                    .map_err(|_| io::Error::other("hyper peer panicked"))?
            })),
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let result = stop();
            if !std::thread::panicking() {
                result.expect("loopback peer failed");
            }
        }
    }
}

/// Listener for synchronous benchmark peers. Accepted sockets are blocking;
/// the accept wait itself is driven by Tokio's readiness reactor.
pub struct CancellableListener {
    runtime: tokio::runtime::Runtime,
    listener: tokio::net::TcpListener,
    stop: oneshot::Receiver<()>,
    closed: bool,
}

impl CancellableListener {
    /// Wrap a listener and return an independent shutdown sender. Sending or
    /// dropping the sender interrupts `accept`, without connecting to the peer.
    pub fn new(listener: TcpListener) -> io::Result<(Self, oneshot::Sender<()>)> {
        listener.set_nonblocking(true)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()?;
        let listener = {
            let _entered = runtime.enter();
            tokio::net::TcpListener::from_std(listener)?
        };
        let (sender, stop) = oneshot::channel();
        Ok((
            Self {
                runtime,
                listener,
                stop,
                closed: false,
            },
            sender,
        ))
    }

    /// Accept one blocking socket, or return `None` after shutdown.
    pub fn accept(&mut self) -> io::Result<Option<TcpStream>> {
        if self.closed {
            return Ok(None);
        }
        let accepted = self.runtime.block_on(async {
            tokio::select! {
                biased;
                _ = &mut self.stop => Ok(None),
                result = self.listener.accept() => result.map(|(socket, _)| Some(socket)),
            }
        })?;
        match accepted {
            Some(socket) => {
                let socket = socket.into_std()?;
                socket.set_nonblocking(false)?;
                Ok(Some(socket))
            }
            None => {
                self.closed = true;
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropping_each_peer_releases_its_listener() {
        use courierust::courierust_body::Body;
        use courierust::courierust_http::{Request, Response};
        for peer in [
            Peer::courierust(ServerConfig::default(), |_: Request<Body>| {
                Response::<Body>::with_status(200.into())
            }),
            Peer::hyper(false, |_, body| body),
            Peer::hyper(true, |_, body| body),
        ] {
            let address = peer.address;
            drop(peer);
            let _listener = TcpListener::bind(address).unwrap();
        }
    }

    #[test]
    fn shutdown_does_not_need_an_incoming_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (mut listener, stop) = CancellableListener::new(listener).unwrap();
        let (done, completed) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            assert!(listener.accept().unwrap().is_none());
            assert!(listener.accept().unwrap().is_none());
            done.send(()).unwrap();
        });
        stop.send(()).unwrap();
        completed
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        thread.join().unwrap();
    }

    #[test]
    fn dropping_shutdown_sender_also_cancels_accept() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (mut listener, stop) = CancellableListener::new(listener).unwrap();
        drop(stop);
        assert!(listener.accept().unwrap().is_none());
    }
}
