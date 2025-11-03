#!/usr/bin/env python3
"""
WebSocket Connection Tester
Tests WebSocket connectivity and SSL negotiation details
"""

import asyncio
import ssl
import sys
import argparse
from typing import Optional
import websockets

async def test_websocket_connection(url: str, timeout: int = 10, wait_time: int = 5) -> dict:
    """
    Test WebSocket connection and gather SSL information
    
    Args:
        url: WebSocket URL (ws:// or wss://)
        timeout: Connection timeout in seconds
        wait_time: Time to wait after ping before closing connection
        
    Returns:
        Dictionary containing connection status and SSL information
    """
    result = {
        'url': url,
        'connected': False,
        'error': None,
        'ssl_info': {}
    }
    
    # Create SSL context to get detailed information
    ssl_context = None
    if url.startswith('wss://'):
        ssl_context = ssl.create_default_context()
        # Enable capturing SSL information
        ssl_context.check_hostname = True
        ssl_context.verify_mode = ssl.CERT_REQUIRED
    
    try:
        # Attempt to connect
        websocket = await asyncio.wait_for(
            websockets.connect(url, ssl=ssl_context),
            timeout=timeout
        )
        
        result['connected'] = True
        
        # Get SSL information if available
        if websocket.transport and hasattr(websocket.transport, 'get_extra_info'):
            ssl_object = websocket.transport.get_extra_info('ssl_object')
            peercert = websocket.transport.get_extra_info('peercert')
            
            if ssl_object:
                result['ssl_info'] = {
                    'version': ssl_object.version(),
                    'cipher': ssl_object.cipher(),
                    'compression': ssl_object.compression(),
                    'selected_alpn_protocol': ssl_object.selected_alpn_protocol(),
                }
                
                # Add certificate information if available
                if peercert:
                    result['ssl_info']['peer_certificate'] = {
                        'subject': dict(x[0] for x in peercert.get('subject', [])),
                        'issuer': dict(x[0] for x in peercert.get('issuer', [])),
                        'version': peercert.get('version'),
                        'serial_number': peercert.get('serialNumber'),
                        'not_before': peercert.get('notBefore'),
                        'not_after': peercert.get('notAfter'),
                    }
        
        # Send a ping to verify the connection is working
        ping_start = asyncio.get_event_loop().time()
        pong_waiter = await websocket.ping()
        await asyncio.wait_for(pong_waiter, timeout=5)
        ping_end = asyncio.get_event_loop().time()
        result['ping_successful'] = True
        result['ping_rtt'] = round((ping_end - ping_start) * 1000, 2)  # RTT in milliseconds
        
        # Wait for specified time and listen for incoming messages
        print(f"\n⏳ Waiting {wait_time} seconds before closing connection...")
        print(f"📨 Listening for incoming messages and sending ping every second...\n")
        
        start_time = asyncio.get_event_loop().time()
        received_messages = []
        ping_results = []
        last_ping_time = start_time
        
        async def receive_messages():
            """Coroutine to receive messages"""
            while (asyncio.get_event_loop().time() - start_time) < wait_time:
                remaining_time = wait_time - (asyncio.get_event_loop().time() - start_time)
                if remaining_time <= 0:
                    break
                try:
                    message = await asyncio.wait_for(websocket.recv(), timeout=min(remaining_time, 0.1))
                    timestamp = asyncio.get_event_loop().time() - start_time
                    
                    # Print the received message
                    if isinstance(message, str):
                        print(f"[{timestamp:.2f}s] 📩 Received text message: {message}")
                        received_messages.append({'type': 'text', 'data': message, 'timestamp': timestamp})
                    elif isinstance(message, bytes):
                        print(f"[{timestamp:.2f}s] 📦 Received binary message: {len(message)} bytes")
                        received_messages.append({'type': 'binary', 'length': len(message), 'timestamp': timestamp})
                        
                except asyncio.TimeoutError:
                    continue
                except websockets.exceptions.ConnectionClosed:
                    print(f"\n⚠️  Connection closed by server")
                    break
        
        async def send_pings():
            """Coroutine to send pings every second"""
            nonlocal last_ping_time
            while (asyncio.get_event_loop().time() - start_time) < wait_time:
                current_time = asyncio.get_event_loop().time()
                
                # Send ping every second
                if current_time - last_ping_time >= 1.0:
                    try:
                        timestamp = current_time - start_time
                        ping_start = asyncio.get_event_loop().time()
                        pong_waiter = await websocket.ping()
                        await asyncio.wait_for(pong_waiter, timeout=5)
                        ping_end = asyncio.get_event_loop().time()
                        rtt = round((ping_end - ping_start) * 1000, 2)
                        
                        print(f"[{timestamp:.2f}s] 🏓 Ping successful (RTT: {rtt}ms)")
                        ping_results.append({'timestamp': timestamp, 'rtt': rtt})
                        last_ping_time = current_time
                        
                    except asyncio.TimeoutError:
                        print(f"[{timestamp:.2f}s] ⚠️  Ping timeout")
                    except websockets.exceptions.ConnectionClosed:
                        break
                
                await asyncio.sleep(0.1)
        
        # Run both tasks concurrently
        try:
            await asyncio.gather(
                receive_messages(),
                send_pings()
            )
        except websockets.exceptions.ConnectionClosed:
            print(f"\n⚠️  Connection closed by server")
        
        result['received_messages'] = received_messages
        result['ping_results'] = ping_results
        print(f"\n⏱️  Wait time elapsed, closing connection.")
        
    except asyncio.TimeoutError:
        result['error'] = f'Connection timeout after {timeout} seconds'
    except websockets.exceptions.InvalidURI as e:
        result['error'] = f'Invalid URI: {e}'
    except websockets.exceptions.InvalidHandshake as e:
        result['error'] = f'Invalid handshake: {e}'
    except ssl.SSLError as e:
        result['error'] = f'SSL error: {e}'
    except Exception as e:
        result['error'] = f'Connection error: {type(e).__name__}: {e}'
    finally:
        if websocket:
            await websocket.close()
    
    return result


def print_result(result: dict) -> None:
    """Print test results in a formatted way"""
    print("\n" + "="*60)
    print(f"WebSocket Connection Test Results")
    print("="*60)
    print(f"\nURL: {result['url']}")
    print(f"Connected: {'✓ Yes' if result['connected'] else '✗ No'}")
    
    if result['error']:
        print(f"\n❌ Error: {result['error']}")
    
    if result.get('ping_successful'):
        rtt = result.get('ping_rtt', 'N/A')
        print(f"Ping Test: ✓ Successful (RTT: {rtt}ms)")
    
    # Print received messages summary
    if result.get('received_messages'):
        messages = result['received_messages']
        text_count = sum(1 for m in messages if m.get('type') == 'text')
        binary_count = sum(1 for m in messages if m.get('type') == 'binary')
        print(f"Messages Received: {len(messages)} total ({text_count} text, {binary_count} binary)")
    
    # Print ping statistics
    if result.get('ping_results'):
        pings = result['ping_results']
        if pings:
            rtts = [p['rtt'] for p in pings]
            avg_rtt = sum(rtts) / len(rtts)
            min_rtt = min(rtts)
            max_rtt = max(rtts)
            print(f"Ping Statistics: {len(pings)} pings sent")
            print(f"  RTT - Min: {min_rtt}ms, Max: {max_rtt}ms, Avg: {avg_rtt:.2f}ms")
    
    # Print SSL information
    if result['ssl_info']:
        print(f"\n{'SSL/TLS Information':─^60}")
        ssl_info = result['ssl_info']
        
        if 'version' in ssl_info:
            print(f"\n  Protocol Version: {ssl_info['version']}")
        
        if 'cipher' in ssl_info and ssl_info['cipher']:
            cipher = ssl_info['cipher']
            print(f"\n  Cipher Suite:")
            print(f"    Name: {cipher[0]}")
            print(f"    Protocol: {cipher[1]}")
            print(f"    Bits: {cipher[2]}")
        
        if ssl_info.get('compression'):
            print(f"\n  Compression: {ssl_info['compression']}")
        else:
            print(f"\n  Compression: None")
        
        if ssl_info.get('selected_alpn_protocol'):
            print(f"  ALPN Protocol: {ssl_info['selected_alpn_protocol']}")
        
        # Print certificate information
        if 'peer_certificate' in ssl_info:
            cert = ssl_info['peer_certificate']
            print(f"\n  {'Certificate Information':─^56}")
            
            if cert.get('subject'):
                print(f"\n    Subject:")
                for key, value in cert['subject'].items():
                    print(f"      {key}: {value}")
            
            if cert.get('issuer'):
                print(f"\n    Issuer:")
                for key, value in cert['issuer'].items():
                    print(f"      {key}: {value}")
            
            if cert.get('not_before'):
                print(f"\n    Valid From: {cert['not_before']}")
            if cert.get('not_after'):
                print(f"    Valid Until: {cert['not_after']}")
            
            if cert.get('serial_number'):
                print(f"    Serial Number: {cert['serial_number']}")
    
    print("\n" + "="*60 + "\n")


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description='Test WebSocket connection and display SSL/TLS information',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s wss://echo.websocket.org
  %(prog)s ws://localhost:8080
  %(prog)s wss://example.com/ws --timeout 20
  %(prog)s wss://echo.websocket.org --wait 10
        """
    )
    
    parser.add_argument(
        'url',
        help='WebSocket URL to test (ws:// or wss://)'
    )
    
    parser.add_argument(
        '-t', '--timeout',
        type=int,
        default=10,
        help='Connection timeout in seconds (default: 10)'
    )
    
    parser.add_argument(
        '-w', '--wait',
        type=int,
        default=5,
        dest='wait_time',
        help='Time to wait after ping before closing connection in seconds (default: 5)'
    )
    
    args = parser.parse_args()
    
    # Validate URL scheme
    if not (args.url.startswith('ws://') or args.url.startswith('wss://')):
        print("Error: URL must start with ws:// or wss://", file=sys.stderr)
        sys.exit(1)
    
    try:
        # Run the async test
        result = asyncio.run(test_websocket_connection(args.url, args.timeout, args.wait_time))
        print_result(result)
        
        # Exit with appropriate code
        sys.exit(0 if result['connected'] else 1)
        
    except KeyboardInterrupt:
        print("\n\nTest interrupted by user", file=sys.stderr)
        sys.exit(130)
    except Exception as e:
        print(f"\nUnexpected error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()

