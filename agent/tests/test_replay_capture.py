from amaterasu.agent import crawl


def test_endpoint_key_str_is_stable_and_templated():
    ep = {"method": "get", "path": "/api/orders/8412", "params": ["id"]}
    assert crawl.endpoint_key_str(ep) == "GET /api/orders/:id (id)"


def test_is_object_scoped_true_on_id_path():
    ep = crawl.to_endpoint({"url": "https://x.test/api/orders/8412", "method": "GET"})
    assert crawl.is_object_scoped(ep) is True


def test_is_object_scoped_true_on_ref_param():
    ep = crawl.to_endpoint({"url": "https://x.test/api/get?order_id=5", "method": "GET"})
    assert crawl.is_object_scoped(ep) is True


def test_is_object_scoped_false_on_plain_page():
    ep = crawl.to_endpoint({"url": "https://x.test/about", "method": "GET"})
    assert crawl.is_object_scoped(ep) is False
