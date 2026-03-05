import json
import threading
import time
from collections import deque

# Simple in-memory storage for messages
_topics = {}
_lock = threading.Lock()

class KafkaProducer:
    def __init__(self, bootstrap_servers=None, value_serializer=None):
        self.value_serializer = value_serializer

    def send(self, topic, value):
        if self.value_serializer:
            value = self.value_serializer(value)
        
        with _lock:
            if topic not in _topics:
                _topics[topic] = deque()
            _topics[topic].append(value)
        return None

class KafkaConsumer:
    def __init__(self, *topics, bootstrap_servers=None, value_deserializer=None, group_id=None):
        self.topics = topics
        self.value_deserializer = value_deserializer
        self.group_id = group_id
        self._pos = {t: 0 for t in topics}

    def __iter__(self):
        while True:
            for topic in self.topics:
                with _lock:
                    queue = _topics.get(topic, deque())
                
                if queue:
                    # Generic message object to mimic kafka-python
                    class MockMessage:
                        def __init__(self, value):
                            self.value = value
                    
                    # In this simple mock, we just pop or peek? 
                    # Real consumers share state per group_id. 
                    # For a POC, we can just pop if we assume one consumer per topic.
                    # But here multiple consumers might be needed? No, each topic has one consumer in this POC.
                    
                    with _lock:
                        if _topics[topic]:
                            raw_val = _topics[topic].popleft()
                            if self.value_deserializer:
                                val = self.value_deserializer(raw_val)
                            else:
                                val = raw_val
                            yield MockMessage(val)
            time.sleep(0.1)
