from apkcallchaingenerator.dataflow.heap import FieldLocation, HeapTaint


def test_instance_fields_are_receiver_sensitive_with_summary_fallback():
    heap = HeapTaint()
    first = FieldLocation("Lx/A;", "value", "Ljava/lang/String;", "alloc:1")
    second = FieldLocation("Lx/A;", "value", "Ljava/lang/String;", "alloc:2")
    summary = FieldLocation("Lx/A;", "value", "Ljava/lang/String;")

    assert heap.write_field(first, True)
    assert heap.read_field(first)
    assert not heap.read_field(second)
    heap.write_field(summary, True)
    assert heap.read_field(second)


def test_collection_store_and_load_preserve_taint():
    heap = HeapTaint()
    assert heap.store_collection("alloc:map", True, "message")
    assert heap.load_collection("alloc:map", "message")
    assert heap.load_collection("alloc:map", "another-key")
