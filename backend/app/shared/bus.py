import asyncio
import logging
from typing import Dict, List, Callable, Any

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("EventBus")

class EventBus:
    def __init__(self):
        self._subscribers: Dict[str, List[Callable[[Dict[str, Any]], Any]]] = {}
        self._global_listeners: List[Callable[[Dict[str, Any]], Any]] = []

    def subscribe(self, event_type: str, callback: Callable[[Dict[str, Any]], Any]):
        if event_type not in self._subscribers:
            self._subscribers[event_type] = []
        self._subscribers[event_type].append(callback)
        logger.info(f"Subscribed callback to event type: {event_type}")

    def register_global_listener(self, callback: Callable[[Dict[str, Any]], Any]):
        self._global_listeners.append(callback)
        logger.info("Registered global event listener")

    async def publish(self, event_type: str, sender: str, data: Dict[str, Any]):
        event = {
            "event_type": event_type,
            "sender": sender,
            "data": data,
            "timestamp": asyncio.get_event_loop().time()
        }
        logger.info(f"Publishing event {event_type} from {sender}")
        
        # Notify subscribers
        callbacks = self._subscribers.get(event_type, [])
        for callback in callbacks:
            if asyncio.iscoroutinefunction(callback):
                asyncio.create_task(callback(event))
            else:
                callback(event)
                
        # Notify global listeners (e.g. WebSocket broadcaster)
        for listener in self._global_listeners:
            if asyncio.iscoroutinefunction(listener):
                asyncio.create_task(listener(event))
            else:
                try:
                    listener(event)
                except Exception as e:
                    logger.error(f"Error in global listener: {e}")

# Global instance of EventBus
bus = EventBus()
