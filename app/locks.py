import threading

# Serializes writes to the desired state and every operation that applies it.
FRONTEND_WRITE_LOCK = threading.RLock()
