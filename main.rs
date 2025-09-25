use io_uring::{opcode, types, IoUring};
use std::collections::HashMap;
use std::net::TcpListener as StdTcpListener;
use std::os::unix::io::{AsRawFd, RawFd};
use libc::{SOL_SOCKET, SO_REUSEADDR, IPPROTO_TCP, TCP_NODELAY};
use rustls::{ServerConfig, ServerConnection};
use rustls_pemfile::{certs, pkcs8_private_keys};
use std::io::{BufReader, Write, Read};
use std::fs::File;
use std::sync::Arc;
use std::time::{Duration, Instant};

const BUFFER_SIZE: usize = 32768; // Increased from 16384
const HTTP_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: keep-alive\r\n\r\nHello, World!";
const RING_SIZE: u32 = 16384;
const BACKLOG: i32 = 4096;
const BATCH_SIZE: usize = 512;
const INITIAL_ACCEPTS: usize = 8192; // Initial number of accepts to queue (limited by ring size)
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60); // Shorter timeout for handshakes

#[derive(Debug, Clone, Copy)]
enum ConnectionState {
    Accepting = 0,
    Reading = 1,
    Writing = 2,
}

#[derive(Debug)]
struct Connection {
    read_buffer: Box<[u8; BUFFER_SIZE]>,
    write_buffer: Vec<u8>,
    write_offset: usize,
    tls_conn: ServerConnection,
    tls_write_pending: bool,
    last_activity: Instant,
    handshake_complete: bool,
    handshake_started: Instant,
    pending_tls_data: Vec<u8>, // Buffer for incomplete TLS records
}

impl Connection {
    fn new(_fd: RawFd, tls_config: Arc<ServerConfig>) -> Result<Self, Box<dyn std::error::Error>> {
        let tls_conn = ServerConnection::new(tls_config)?;
        let now = Instant::now();
        
        Ok(Self {
            read_buffer: Box::new([0u8; BUFFER_SIZE]),
            write_buffer: Vec::with_capacity(BUFFER_SIZE * 2), // Larger capacity
            write_offset: 0,
            tls_conn,
            tls_write_pending: false,
            last_activity: now,
            handshake_complete: false,
            handshake_started: now,
            pending_tls_data: Vec::new(),
        })
    }

    fn update_activity(&mut self) {
        self.last_activity = Instant::now();
    }

    fn is_expired(&self) -> bool {
        self.last_activity.elapsed() > CONNECTION_TIMEOUT
    }

    fn is_handshake_expired(&self) -> bool {
        !self.handshake_complete && self.handshake_started.elapsed() > HANDSHAKE_TIMEOUT
    }
}

struct Server {
    ring: IoUring,
    listener_fd: RawFd,
    connections: HashMap<RawFd, Connection>,
    completion_buffer: Vec<(RawFd, ConnectionState, i32)>,
    tls_config: Arc<ServerConfig>,
    last_cleanup: Instant,
}

impl Server {
    fn new(port: u16, cert_path: &str, key_path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let tls_config = Self::load_tls_config(cert_path, key_path)?;
        
        let listener = StdTcpListener::bind(("0.0.0.0", port))?;
        let listener_fd = listener.as_raw_fd();
        
        unsafe {
            let optval: libc::c_int = 1;
            libc::setsockopt(
                listener_fd,
                SOL_SOCKET,
                SO_REUSEADDR,
                &optval as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            
            #[cfg(target_os = "linux")]
            libc::setsockopt(
                listener_fd,
                SOL_SOCKET,
                libc::SO_REUSEPORT,
                &optval as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );

            libc::listen(listener_fd, BACKLOG);
        }

        let ring = IoUring::new(RING_SIZE)?;
        println!("HTTPS Server listening on 0.0.0.0:{}", port);
        std::mem::forget(listener);
        
        Ok(Self {
            ring,
            listener_fd,
            connections: HashMap::with_capacity(10000),
            completion_buffer: Vec::with_capacity(BATCH_SIZE),
            tls_config,
            last_cleanup: Instant::now(),
        })
    }

    fn load_tls_config(cert_path: &str, key_path: &str) -> Result<Arc<ServerConfig>, Box<dyn std::error::Error>> {
        let cert_file = File::open(cert_path)?;
        let mut cert_reader = BufReader::new(cert_file);
        let cert_chain = certs(&mut cert_reader)?
            .into_iter()
            .map(rustls::Certificate)
            .collect();

        let key_file = File::open(key_path)?;
        let mut key_reader = BufReader::new(key_file);
        let mut keys = pkcs8_private_keys(&mut key_reader)?;
        
        if keys.is_empty() {
            return Err("No private key found".into());
        }
        
        let private_key = rustls::PrivateKey(keys.remove(0));

        // Optimized TLS configuration for faster handshakes
        let config = ServerConfig::builder()
            .with_safe_defaults()
            .with_no_client_auth()
            .with_single_cert(cert_chain, private_key)?;

        Ok(Arc::new(config))
    }

    fn cleanup_expired_connections(&mut self) {
        let now = Instant::now();
        if now.duration_since(self.last_cleanup) < Duration::from_secs(1) { // More frequent cleanup
            return;
        }

        let expired_fds: Vec<RawFd> = self.connections
            .iter()
            .filter(|(_, conn)| conn.is_expired() || conn.is_handshake_expired())
            .map(|(&fd, _)| fd)
            .collect();

        for fd in expired_fds {
            if let Some(conn) = self.connections.get(&fd) {
                if conn.is_handshake_expired() {
                    eprintln!("Closing connection due to handshake timeout: {}", fd);
                } else {
                    eprintln!("Closing expired connection: {}", fd);
                }
            }
            self.close_connection(fd);
        }

        self.last_cleanup = now;
    }

    fn run(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        // Queue initial accepts
        for _ in 0..INITIAL_ACCEPTS {
            self.queue_accept()?;
        }

        loop {
            self.cleanup_expired_connections();

            let submitted = self.ring.submit()?;
            
            if submitted > 0 {
                let cq = self.ring.completion();
                self.completion_buffer.clear();
                
                for cqe in cq.take(BATCH_SIZE) {
                    let user_data = cqe.user_data();
                    let result = cqe.result();
                    
                    let fd = (user_data >> 32) as RawFd;
                    let state_int = (user_data & 0xFFFFFFFF) as u32;
                    let state = match state_int {
                        0 => ConnectionState::Accepting,
                        1 => ConnectionState::Reading,
                        2 => ConnectionState::Writing,
                        _ => continue,
                    };
                    
                    self.completion_buffer.push((fd, state, result));
                }

                let completions_to_process: Vec<_> = self.completion_buffer.drain(..).collect();
                for (fd, state, result) in completions_to_process {
                    if let Err(e) = self.handle_completion(fd, state, result) {
                        eprintln!("Error handling completion for fd {}: {}", fd, e);
                        self.close_connection(fd);
                    }
                }
            } else {
                self.ring.submit_and_wait(1)?;
                
                let single_completions: Vec<_> = {
                    let cq = self.ring.completion();
                    cq.take(BATCH_SIZE).filter_map(|cqe| {
                        let user_data = cqe.user_data();
                        let result = cqe.result();
                        
                        let fd = (user_data >> 32) as RawFd;
                        let state_int = (user_data & 0xFFFFFFFF) as u32;
                        let state = match state_int {
                            0 => ConnectionState::Accepting,
                            1 => ConnectionState::Reading,
                            2 => ConnectionState::Writing,
                            _ => return None,
                        };
                        
                        Some((fd, state, result))
                    }).collect()
                };

                for (fd, state, result) in single_completions {
                    if let Err(e) = self.handle_completion(fd, state, result) {
                        eprintln!("Error handling completion for fd {}: {}", fd, e);
                        self.close_connection(fd);
                    }
                }
            }
        }
    }

    fn close_connection(&mut self, fd: RawFd) {
        if fd == self.listener_fd {
            return;
        }
        
        unsafe { libc::close(fd); }
        self.connections.remove(&fd);
    }

    fn queue_accept(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let user_data = ((self.listener_fd as u64) << 32) | (ConnectionState::Accepting as u64);
        
        let accept_e = opcode::Accept::new(
            types::Fd(self.listener_fd),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        ).build()
        .user_data(user_data);

        unsafe {
            self.ring.submission().push(&accept_e)?;
        }
        
        Ok(())
    }

    fn queue_read(&mut self, client_fd: RawFd) -> Result<(), Box<dyn std::error::Error>> {
        let user_data = ((client_fd as u64) << 32) | (ConnectionState::Reading as u64);
        
        if let Some(connection) = self.connections.get_mut(&client_fd) {
            connection.update_activity();
            
            let read_e = opcode::Read::new(
                types::Fd(client_fd),
                connection.read_buffer.as_mut_ptr(),
                BUFFER_SIZE as u32,
            ).build()
            .user_data(user_data);

            unsafe {
                self.ring.submission().push(&read_e)?;
            }
        }
        
        Ok(())
    }

    fn queue_write(&mut self, client_fd: RawFd) -> Result<(), Box<dyn std::error::Error>> {
        let user_data = ((client_fd as u64) << 32) | (ConnectionState::Writing as u64);
        
        if let Some(connection) = self.connections.get(&client_fd) {
            if connection.write_offset < connection.write_buffer.len() {
                let remaining = &connection.write_buffer[connection.write_offset..];
                
                let write_e = opcode::Write::new(
                    types::Fd(client_fd),
                    remaining.as_ptr(),
                    remaining.len() as u32,
                ).build()
                .user_data(user_data);

                unsafe {
                    self.ring.submission().push(&write_e)?;
                }
            }
        }
        
        Ok(())
    }

    fn handle_completion(
        &mut self,
        fd: RawFd,
        state: ConnectionState,
        result: i32,
    ) -> Result<(), Box<dyn std::error::Error>> {
        match state {
            ConnectionState::Accepting => {
                self.handle_accept(result)?;
            }
            ConnectionState::Reading => self.handle_read(fd, result)?,
            ConnectionState::Writing => self.handle_write(fd, result)?,
        }
        Ok(())
    }

    fn handle_accept(&mut self, result: i32) -> Result<(), Box<dyn std::error::Error>> {
        if result < 0 {
            eprintln!("Accept failed with error: {}", result);
            // Queue another accept to maintain availability
            self.queue_accept()?;
            return Ok(());
        }

        let client_fd = result;
        
        unsafe {
            let optval: libc::c_int = 1;
            
            // Critical: Set TCP_NODELAY first for faster handshakes
            libc::setsockopt(
                client_fd,
                IPPROTO_TCP,
                TCP_NODELAY,
                &optval as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            
            libc::setsockopt(
                client_fd,
                SOL_SOCKET,
                libc::SO_KEEPALIVE,
                &optval as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );

            // Set non-blocking mode
            let flags = libc::fcntl(client_fd, libc::F_GETFL, 0);
            libc::fcntl(client_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);

            // Larger buffers for faster data transfer
            let buffer_size: libc::c_int = 131072; // Increased from 65536
            libc::setsockopt(
                client_fd,
                SOL_SOCKET,
                libc::SO_RCVBUF,
                &buffer_size as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );

            libc::setsockopt(
                client_fd,
                SOL_SOCKET,
                libc::SO_SNDBUF,
                &buffer_size as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }

        let connection = Connection::new(client_fd, self.tls_config.clone())?;
        self.connections.insert(client_fd, connection);

        self.queue_read(client_fd)?;
        
        // Always queue another accept to handle the next incoming connection
        self.queue_accept()?;

        Ok(())
    }

    fn handle_read(&mut self, client_fd: RawFd, result: i32) -> Result<(), Box<dyn std::error::Error>> {
        if result <= 0 {
            if result == 0 {
                // Connection closed cleanly
            } else if result == -104 {
                // ECONNRESET 
            } else {
                eprintln!("Read error for fd {}: {}", client_fd, result);
            }
            self.close_connection(client_fd);
            return Ok(());
        }

        let bytes_read = result as usize;
        
        if let Some(connection) = self.connections.get_mut(&client_fd) {
            connection.update_activity();
            
            // Append new data to pending buffer for proper TLS record handling
            connection.pending_tls_data.extend_from_slice(&connection.read_buffer[..bytes_read]);
            
            // Try to process all available TLS data
            let mut cursor = std::io::Cursor::new(&connection.pending_tls_data);
            match connection.tls_conn.read_tls(&mut cursor) {
                Ok(bytes_consumed) if bytes_consumed > 0 => {
                    // Remove consumed bytes from pending buffer
                    connection.pending_tls_data.drain(..bytes_consumed);
                    
                    match connection.tls_conn.process_new_packets() {
                        Ok(_) => {
                            // Always handle TLS output first
                            let mut needs_write = false;
                            connection.write_buffer.clear();
                            connection.write_offset = 0;
                            
                            match connection.tls_conn.write_tls(&mut connection.write_buffer) {
                                Ok(tls_bytes_written) if tls_bytes_written > 0 => {
                                    needs_write = true;
                                }
                                Ok(_) => {
                                    // No TLS data to send
                                }
                                Err(e) => {
                                    eprintln!("TLS write error for fd {}: {}", client_fd, e);
                                    self.close_connection(client_fd);
                                    return Ok(());
                                }
                            }
                            
                            // Update handshake status
                            let was_handshaking = !connection.handshake_complete;
                            connection.handshake_complete = !connection.tls_conn.is_handshaking();
                            
                            if was_handshaking && connection.handshake_complete {
                                println!("TLS handshake completed for fd {} in {:?}", 
                                    client_fd, 
                                    connection.handshake_started.elapsed());
                            }

                            // Send TLS data immediately if available
                            if needs_write {
                                self.queue_write(client_fd)?;
                                return Ok(());
                            }

                            // Process application data if handshake is complete
                            if connection.handshake_complete {
                                let mut app_buffer = vec![0u8; 4096];
                                
                                match connection.tls_conn.reader().read(&mut app_buffer) {
                                    Ok(app_bytes) if app_bytes > 0 => {
                                        let request = std::str::from_utf8(&app_buffer[..app_bytes])
                                            .unwrap_or("");
                                        
                                        if request.starts_with("GET") || request.starts_with("POST") || 
                                           request.starts_with("HEAD") || request.contains("HTTP/") {
                                            
                                            match connection.tls_conn.writer().write(HTTP_RESPONSE) {
                                                Ok(_) => {
                                                    connection.write_buffer.clear();
                                                    connection.write_offset = 0;
                                                    
                                                    match connection.tls_conn.write_tls(&mut connection.write_buffer) {
                                                        Ok(response_bytes) if response_bytes > 0 => {
                                                            self.queue_write(client_fd)?;
                                                            return Ok(());
                                                        }
                                                        Ok(_) => {
                                                            // No response data, continue reading
                                                            self.queue_read(client_fd)?;
                                                        }
                                                        Err(e) => {
                                                            eprintln!("Failed to write TLS response: {}", e);
                                                            self.close_connection(client_fd);
                                                            return Ok(());
                                                        }
                                                    }
                                                }
                                                Err(e) => {
                                                    eprintln!("Failed to write HTTP response: {}", e);
                                                    self.close_connection(client_fd);
                                                    return Ok(());
                                                }
                                            }
                                        } else {
                                            // Continue reading for complete request
                                            self.queue_read(client_fd)?;
                                        }
                                    }
                                    Ok(_) => {
                                        // No application data, continue reading
                                        self.queue_read(client_fd)?;
                                    }
                                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                        // No data ready, continue reading
                                        self.queue_read(client_fd)?;
                                    }
                                    Err(e) => {
                                        eprintln!("Application data read error: {}", e);
                                        // Try to continue rather than close immediately
                                        self.queue_read(client_fd)?;
                                    }
                                }
                            } else {
                                // Still handshaking, continue reading
                                self.queue_read(client_fd)?;
                            }
                        }
                        Err(e) => {
                            eprintln!("TLS process error for fd {}: {}", client_fd, e);
                            self.close_connection(client_fd);
                        }
                    }
                }
                Ok(_) => {
                    // No bytes consumed, might need more data
                    self.queue_read(client_fd)?;
                }
                Err(e) => {
                    eprintln!("TLS read error for fd {}: {}", client_fd, e);
                    self.close_connection(client_fd);
                }
            }
        }

        Ok(())
    }

    fn handle_write(&mut self, client_fd: RawFd, result: i32) -> Result<(), Box<dyn std::error::Error>> {
        if result <= 0 {
            eprintln!("Write error for fd {}: {}", client_fd, result);
            self.close_connection(client_fd);
            return Ok(());
        }

        if let Some(connection) = self.connections.get_mut(&client_fd) {
            connection.update_activity();
            let bytes_written = result as usize;
            connection.write_offset += bytes_written;
            
            if connection.write_offset < connection.write_buffer.len() {
                // Partial write, continue with remaining data
                self.queue_write(client_fd)?;
            } else {
                // Complete write
                connection.write_buffer.clear();
                connection.write_offset = 0;
                connection.tls_write_pending = false;
                
                // Continue reading
                self.queue_read(client_fd)?;
            }
        }

        Ok(())
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("Starting optimized io_uring Rust HTTPS server with unlimited concurrent accepts...");
    
    let cert_path = std::env::args().nth(1).unwrap_or_else(|| "cert.pem".to_string());
    let key_path = std::env::args().nth(2).unwrap_or_else(|| "key.pem".to_string());
    
    if !std::path::Path::new(&cert_path).exists() {
        eprintln!("Certificate file not found: {}", cert_path);
        eprintln!("Usage: {} [cert.pem] [key.pem]", std::env::args().next().unwrap());
        eprintln!("\nTo generate optimized self-signed certificates for testing:");
        eprintln!("openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes -subj '/CN=localhost'");
        return Err("Certificate file not found".into());
    }
    
    if !std::path::Path::new(&key_path).exists() {
        eprintln!("Private key file not found: {}", key_path);
        return Err("Private key file not found".into());
    }
    
    unsafe {
        if libc::geteuid() == 0 {
            println!("Running as root - setting process priority");
            libc::nice(-10);
        }
    }
    
    let mut server = match Server::new(8443, &cert_path, &key_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to create HTTPS server: {}", e);
            eprintln!("Make sure:");
            eprintln!("1. Port 8443 is not in use");
            eprintln!("2. Your kernel supports io_uring (Linux 5.1+)");
            eprintln!("3. Certificate and key files are valid");
            eprintln!("4. You have sufficient privileges");
            return Err(e);
        }
    };
    
    server.run()
}