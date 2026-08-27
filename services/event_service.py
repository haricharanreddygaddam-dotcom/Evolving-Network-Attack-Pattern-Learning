class EventService:

    def __init__(self):
        self.listeners = []

    def register(self, listener):
        self.listeners.append(listener)

    def publish(self, event):

        for listener in self.listeners:
            listener(event)


event_service = EventService()