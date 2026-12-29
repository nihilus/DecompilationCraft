"""`ida_gdl` shim: flow graphs and GDL charts are not modelled.

Known entry points and graph classes raise ``NotImplementedError``
naming the object; any other attribute does too via module
``__getattr__``.
"""


def _unsupported(name):
    def func(*args, **kwargs):
        raise NotImplementedError(
            "ida_gdl.%s: flow graphs/GDL charts are not modelled by the "
            "DecompilationCraft Python bindings (see docs/PYTHON_API.md)"
            % name
        )

    func.__name__ = name
    return func


class _UnsupportedGraph:
    def __init__(self, *args, **kwargs):
        raise NotImplementedError(
            "ida_gdl.%s: flow graphs/GDL charts are not modelled by the "
            "DecompilationCraft Python bindings (see docs/PYTHON_API.md)"
            % type(self).__name__
        )


class FlowChart(_UnsupportedGraph):
    pass


class qflow_chart_t(_UnsupportedGraph):
    pass


class flow_graph_t(_UnsupportedGraph):
    pass


class basic_block_t(_UnsupportedGraph):
    pass


gen_flow_graph = _unsupported("gen_flow_graph")
gen_simple_call_chart = _unsupported("gen_simple_call_chart")
gen_complex_call_chart = _unsupported("gen_complex_call_chart")
create_graph_viewer = _unsupported("create_graph_viewer")
viewer_get_gli = _unsupported("viewer_get_gli")
new_graph_viewer = _unsupported("new_graph_viewer")


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_gdl.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
