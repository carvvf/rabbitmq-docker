%% Native event-order regression using the shipped coordinator and Ra monitor API.
-module(stream_recovery_regression).
-export([run/0]).
-include("rabbit_stream_coordinator.hrl").

run() ->
    Module = rabbit_stream_coordinator,
    {Module, Patched, Path} = code:get_object_code(Module),
    OriginalPath = "/usr/share/rabbitmq-build/native-patch/original/rabbit_stream_coordinator.beam",
    {ok, Original} = file:read_file(OriginalPath),
    {module, Module} = code:load_binary(Module, "original", Original),
    {Replica, Initial} = fixture(),
    {StockState, StockEffects} = late_down(Replica, Initial),
    [{monitor, node, _}] = StockEffects,
    BaseMonitors = registered(node()),
    BaseMonitors = ra_monitors:add(node(), machine, BaseMonitors),
    no_event = event(),
    _ = code:purge(Module),
    {module, Module} = code:load_binary(Module, Path, Patched),
    {FixedState, FixedEffects} = late_down(Replica, Initial),
    %% Followers and mixed binaries produce exactly the same replicated state.
    StockState = FixedState,
    N = node(Replica),
    [{demonitor, node, N}, {monitor, node, N}] = FixedEffects,
    Monitors = ra_monitors:add(N, machine, ra_monitors:remove(N, machine, BaseMonitors)),
    {nodeup, N, []} = event(),
    {Recovered, ok, [{monitor, process, Replica}]} =
        rabbit_stream_coordinator:apply(meta(), {nodeup, N}, FixedState),
    running = member_state(Recovered, N),
    %% A fresh process monitor observes the old dead PID, rather than waiting
    %% indefinitely for another distribution connection event.
    Ref = erlang:monitor(process, Replica),
    receive {'DOWN', Ref, process, Replica, noproc} -> ok after 1000 -> error(missing_noproc) end,
    {DeadState, ok, RestartEffects} = rabbit_stream_coordinator:apply(
        meta(), {down, Replica, noproc}, Recovered),
    true = DeadState =/= Recovered,
    true = RestartEffects =/= [],
    %% A duplicate delayed DOWN is bounded and does not change replicated state.
    {FixedState, ok, FixedEffects} = rabbit_stream_coordinator:apply(
        meta(), {down, Replica, noconnection}, FixedState),
    %% The old, ordinary DOWN-before-UP ordering still returns to running.
    {Early, ok, FixedEffects} = rabbit_stream_coordinator:apply(
        meta(), {down, Replica, noconnection}, Initial),
    {_, ok, [{monitor, process, Replica}]} = rabbit_stream_coordinator:apply(
        meta(), {nodeup, N}, Early),
    %% Ra's non-machine monitor consumers retain their own registration.
    Aux = ra_monitors:add(N, aux, Monitors),
    {nodeup, N, []} = event(),
    Aux1 = ra_monitors:remove(N, machine, Aux),
    [aux] = ra_monitors:components(N, Aux1),
    Aux2 = ra_monitors:add(N, machine, Aux1),
    [aux, machine] = lists:sort(ra_monitors:components(N, Aux2)),
    {nodeup, N, []} = event(),
    %% A genuinely disconnected node emits nodedown and stays subscribed.
    Missing = 'missing@invalid',
    MissingMonitors = registered(Missing),
    Missing1 = ra_monitors:add(Missing, machine,
                               ra_monitors:remove(Missing, machine, MissingMonitors)),
    {nodedown, Missing, []} = event(),
    [machine] = ra_monitors:components(Missing, Missing1),
    no_event = event(),
    9 = rabbit_stream_coordinator:version(),
    io:format("Native stream regression passed: late DOWN, normal ordering, dead PID, duplicate events, disconnected node, monitor consumers, mixed-state compatibility.~n"),
    ok.

registered(Node) ->
    Result = ra_monitors:add(Node, machine, ra_monitors:init()),
    Event = case Node == node() of true -> nodeup; false -> nodedown end,
    {Event, Node, []} = event(),
    Result.

event() ->
    receive Event -> Event after 20 -> no_event end.

meta() -> #{index => 1, term => 1, machine_version => 9, system_time => 2}.

late_down(Replica, Initial) ->
    N = node(Replica),
    {Initial, ok, []} = rabbit_stream_coordinator:apply(meta(), {nodeup, N}, Initial),
    {State, ok, Effects} = rabbit_stream_coordinator:apply(
        meta(), {down, Replica, noconnection}, Initial),
    disconnected = member_state(State, N),
    {State, Effects}.

member_state(#rabbit_stream_coordinator{streams = #{"regression" := #stream{members = M}}}, N) ->
    #member{state = {State, 1, _}} = maps:get(N, M),
    State.

fixture() ->
    Pid = spawn(fun() -> ok end),
    Ref = erlang:monitor(process, Pid),
    receive {'DOWN', Ref, process, Pid, _} -> ok end,
    Writer = remote_pid(Pid),
    Conf = #{name => "regression", nodes => [node(Writer), node(Pid)], retention => []},
    Stream = #stream{id = "regression", epoch = 1, conf = Conf,
                     nodes = maps:get(nodes, Conf), mnesia = {updated, 1},
                     members = #{node(Writer) => #member{role = {writer, 1}, conf = Conf,
                                                        state = {running, 1, Writer}},
                                 node(Pid) => #member{role = {replica, 1}, conf = Conf,
                                                     state = {running, 1, Pid}}}},
    Base = rabbit_stream_coordinator:init(#{}),
    {Pid, Base#rabbit_stream_coordinator{streams = #{"regression" => Stream},
                                       monitors = #{Pid => {"regression", member}}}}.

remote_pid(Pid) ->
    NodeBin = <<"writer@invalid">>,
    PrefixSize = byte_size(term_to_binary(node())) + 1,
    <<Prefix:PrefixSize/binary, Tail/binary>> = term_to_binary(Pid),
    <<_:8, Type:8, _/binary>> = Prefix,
    binary_to_term(<<131, Type, 100, (byte_size(NodeBin)):16, NodeBin/binary, Tail/binary>>).
