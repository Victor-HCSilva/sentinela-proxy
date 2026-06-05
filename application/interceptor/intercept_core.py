from queue import Queue

from mitmproxy import http


class Interceptor:
    def __init__(self, gui_queue: Queue):
        self.gui_queue = gui_queue
        self.pending_flows = {}

    def request(self, flow: http.HTTPFlow):
        if "/checkout" in flow.request.path:
            self.pending_flows[flow.id] = flow

            flow.intercept()

            self.gui_queue.put(
                {
                    "flow_id": flow.id,
                    "url": flow.request.url,
                    "headers": dict(flow.request.headers),
                    "body": flow.request.get_text(),
                }
            )

    def insert_into_body(self, flow: http.HTTPFlow, body: str):
        flow.request.set_text(body)

    def insert_into_headers(self, flow: http.HTTPFlow, headers: dict):
        flow.request.headers.clear()

        for key, value in headers.items():
            flow.request.headers[key] = value

    def save_and_continue(self):

        flow = self.pending_flows[self.current_flow_id]

        body = self.body_box.get("1.0", "end")

        flow.request.set_text(body)

        flow.resume()

        del self.pending_flows[self.current_flow_id]
