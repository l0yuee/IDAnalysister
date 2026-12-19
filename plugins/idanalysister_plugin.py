"""Install this file in IDA's plugins directory after installing the package."""


def PLUGIN_ENTRY():
    from idanalysister.ui.plugin import AnalysisPlugin

    return AnalysisPlugin()
