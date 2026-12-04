package opensuitemcp.server

sealed class ServerState {
    data object Starting : ServerState()
    data object Running : ServerState()
    data object Stopping : ServerState()
    data object Stopped : ServerState()
    data class Failed(val exception: Throwable) : ServerState()
}
