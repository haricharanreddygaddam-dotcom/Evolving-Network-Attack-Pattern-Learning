# ============================================================
# SOCKET.IO SERVICE
# ============================================================

socketio = None


# ============================================================
# INITIALIZE SOCKET.IO
# ============================================================

def initialize_socket(socket):

    global socketio

    socketio = socket

    print("✅ Socket.IO initialized")


# ============================================================
# SECURITY EVENT
# ============================================================

def emit_security_event(event):

    print("\n📤 Sending Security Event")

    if socketio is None:

        print("❌ Socket.IO is not initialized")

        return

    if not isinstance(event, dict):

        print("❌ Security event must be a dictionary")

        return

    print("📡 Event keys:")
    print(list(event.keys()))

    # --------------------------------------------------------
    # Send COMPLETE security event
    # --------------------------------------------------------

    socketio.emit(
        "security_event",
        event,
        namespace="/"
    )

    print("✅ Security Event Sent")


# ============================================================
# TRAFFIC EVENT
# ============================================================

def emit_traffic_event(packet):

    print("\n📤 Sending Traffic Event")

    if socketio is None:

        print("❌ Socket.IO is not initialized")

        return

    if not isinstance(packet, dict):

        print("❌ Traffic event must be a dictionary")

        return

    print("📡 Traffic keys:")
    print(list(packet.keys()))

    # --------------------------------------------------------
    # Send COMPLETE traffic event
    # --------------------------------------------------------

    socketio.emit(
        "traffic",
        packet,
        namespace="/"
    )

    print("✅ Traffic Event Sent")