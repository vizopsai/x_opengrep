open Common
open Shape_and_sig
module T = Taint
module Log = Log_tainting.Log

type portable_effect =
  | ParamToReturn of { param_idx : int }
  | ParamFieldToReturn of { param_idx : int; field : string }
  | SourceToReturn

type portable_signature = {
  fn_name : string;
  arity : int;
  params : string list;
  effects : portable_effect list;
}

type portable_database = {
  version : int;
  file : string;
  signatures : portable_signature list;
}

let portable_effect_to_json (eff : portable_effect) : JSON.t =
  match eff with
  | ParamToReturn { param_idx } ->
      JSON.Object
        [
          ("type", JSON.String "param_to_return");
          ("param_idx", JSON.Int param_idx);
        ]
  | ParamFieldToReturn { param_idx; field } ->
      JSON.Object
        [
          ("type", JSON.String "param_field_to_return");
          ("param_idx", JSON.Int param_idx);
          ("field", JSON.String field);
        ]
  | SourceToReturn ->
      JSON.Object [ ("type", JSON.String "source_to_return") ]

let portable_sig_to_json (sig_ : portable_signature) : JSON.t =
  JSON.Object
    [
      ("fn_name", JSON.String sig_.fn_name);
      ("arity", JSON.Int sig_.arity);
      ("params", JSON.Array (List.map (fun s -> JSON.String s) sig_.params));
      ("effects", JSON.Array (List.map portable_effect_to_json sig_.effects));
    ]

let portable_db_to_json (db : portable_database) : JSON.t =
  JSON.Object
    [
      ("version", JSON.Int db.version);
      ("file", JSON.String db.file);
      ( "signatures",
        JSON.Array (List.map portable_sig_to_json db.signatures) );
    ]

let extract_portable_effects (sig_ : Signature.t) : portable_effect list =
  sig_.effects |> Effects.elements
  |> List_.filter_map (fun eff ->
         match eff with
         | Effect.ToReturn { data_taints; _ } ->
             let effs =
               data_taints |> T.Taint_set.elements
               |> List_.filter_map (fun (t : T.taint) ->
                      match t.orig with
                      | T.Var { base = T.BArg { index; _ }; offset = [] } ->
                          Some (ParamToReturn { param_idx = index })
                      | T.Var
                          {
                            base = T.BArg { index; _ };
                            offset = [ T.Ofld fld ];
                          } ->
                          Some
                            (ParamFieldToReturn
                               { param_idx = index; field = fst fld.IL.ident })
                      | _ -> Some SourceToReturn)
             in
             (match effs with
             | [] -> None
             | _ -> Some effs)
         | _ -> None)
  |> List.flatten

let export_signatures (db : signature_database) (source_file : string)
    (output_path : string) : unit =
  let portable_sigs =
    FunctionMap.fold
      (fun fn_id sig_set acc ->
        let fn_name = show_fn_id fn_id in
        SignatureSet.fold
          (fun (ext_sig : extended_sig) acc2 ->
            let effects = extract_portable_effects ext_sig.sig_ in
            let params =
              ext_sig.sig_.params
              |> List_.map (function
                   | Signature.P s -> s
                   | Signature.Other -> "_")
            in
            let psig =
              {
                fn_name;
                arity = ext_sig.arity;
                params;
                effects;
              }
            in
            psig :: acc2)
          sig_set acc)
      db.signatures []
  in
  let pdb =
    { version = 1; file = source_file; signatures = portable_sigs }
  in
  let json = portable_db_to_json pdb in
  let json_str = JSON.string_of_json json in
  UFile.write_file (Fpath.v output_path) json_str;
  Log.info (fun m ->
      m "INTERFILE: Exported %d signatures to %s" (List.length portable_sigs)
        output_path)

let make_il_name (s : string) : IL.name =
  {
    IL.ident = (s, Tok.unsafe_fake_tok s);
    sid = AST_generic.SId.unsafe_default;
    id_info = AST_generic.empty_id_info ();
  }

let split_on_double_colon (s : string) : string list =
  let rec aux acc start =
    match String.index_from_opt s start ':' with
    | None -> List.rev (String.sub s start (String.length s - start) :: acc)
    | Some i ->
        if i + 1 < String.length s && Char.equal (String.get s (i + 1)) ':' then
          aux (String.sub s start (i - start) :: acc) (i + 2)
        else aux acc (i + 1)
  in
  aux [] 0

let reconstruct_fn_id (fn_name : string) : fn_id =
  let parts = split_on_double_colon fn_name in
  parts
  |> List.map (fun s ->
         if s = "<anon>" || s = "" then None
         else Some (make_il_name s))

let reconstruct_effect (params : string list) (eff : portable_effect) :
    Effect.t =
  match eff with
  | ParamToReturn { param_idx } ->
      let name =
        if param_idx < List.length params then List.nth params param_idx
        else Printf.sprintf "arg%d" param_idx
      in
      let arg = { T.name; index = param_idx } in
      let taint = T.{ orig = Var { base = BArg arg; offset = [] }; tokens = [] } in
      let taint_set = T.Taint_set.singleton taint in
      Effect.ToReturn
        {
          data_taints = taint_set;
          data_shape = Shape.Bot;
          control_taints = T.Taint_set.empty;
          return_tok = Tok.unsafe_fake_tok "interfile";
        }
  | ParamFieldToReturn { param_idx; field } ->
      let name =
        if param_idx < List.length params then List.nth params param_idx
        else Printf.sprintf "arg%d" param_idx
      in
      let arg = { T.name; index = param_idx } in
      let fld_name = make_il_name field in
      let taint =
        T.
          {
            orig = Var { base = BArg arg; offset = [ Ofld fld_name ] };
            tokens = [];
          }
      in
      let taint_set = T.Taint_set.singleton taint in
      Effect.ToReturn
        {
          data_taints = taint_set;
          data_shape = Shape.Bot;
          control_taints = T.Taint_set.empty;
          return_tok = Tok.unsafe_fake_tok "interfile";
        }
  | SourceToReturn ->
      let arg = { T.name = "__interfile_source"; index = 0 } in
      let taint = T.{ orig = Var { base = BArg arg; offset = [] }; tokens = [] } in
      let taint_set = T.Taint_set.singleton taint in
      Effect.ToReturn
        {
          data_taints = taint_set;
          data_shape = Shape.Bot;
          control_taints = T.Taint_set.empty;
          return_tok = Tok.unsafe_fake_tok "interfile_source";
        }

let parse_portable_effect (json : JSON.t) : portable_effect option =
  match json with
  | JSON.Object fields -> (
      let type_str =
        match List.assoc_opt "type" fields with
        | Some (JSON.String s) -> Some s
        | _ -> None
      in
      let param_idx =
        match List.assoc_opt "param_idx" fields with
        | Some (JSON.Int i) -> Some i
        | _ -> None
      in
      match (type_str, param_idx) with
      | Some "param_to_return", Some idx ->
          Some (ParamToReturn { param_idx = idx })
      | Some "param_field_to_return", Some idx -> (
          match List.assoc_opt "field" fields with
          | Some (JSON.String f) ->
              Some (ParamFieldToReturn { param_idx = idx; field = f })
          | _ -> None)
      | Some "source_to_return", _ -> Some SourceToReturn
      | _ -> None)
  | _ -> None

let parse_portable_sig (json : JSON.t) : portable_signature option =
  match json with
  | JSON.Object fields -> (
      let fn_name =
        match List.assoc_opt "fn_name" fields with
        | Some (JSON.String s) -> Some s
        | _ -> None
      in
      let arity =
        match List.assoc_opt "arity" fields with
        | Some (JSON.Int i) -> Some i
        | _ -> None
      in
      let params =
        match List.assoc_opt "params" fields with
        | Some (JSON.Array arr) ->
            Some
              (List_.filter_map
                 (function JSON.String s -> Some s | _ -> None)
                 arr)
        | _ -> None
      in
      let effects =
        match List.assoc_opt "effects" fields with
        | Some (JSON.Array arr) -> Some (List_.filter_map parse_portable_effect arr)
        | _ -> None
      in
      match (fn_name, arity, params, effects) with
      | Some fn, Some ar, Some ps, Some effs ->
          Some { fn_name = fn; arity = ar; params = ps; effects = effs }
      | _ -> None)
  | _ -> None

let import_signatures (input_path : string) : signature_database =
  let content = UFile.read_file (Fpath.v input_path) in
  let json = JSON.json_of_string content in
  let sigs =
    match json with
    | JSON.Object fields -> (
        match List.assoc_opt "signatures" fields with
        | Some (JSON.Array arr) -> List_.filter_map parse_portable_sig arr
        | _ -> [])
    | _ -> []
  in
  let db = empty_signature_database () in
  let db =
    List.fold_left
      (fun acc psig ->
        let fn_id = reconstruct_fn_id psig.fn_name in
        let params =
          psig.params
          |> List_.map (fun s -> if s = "_" then Signature.Other else Signature.P s)
        in
        (* Only import param-flow effects; SourceToReturn is an artifact of
           the universal extraction rule and would incorrectly propagate taint *)
        let propagation_effects =
          psig.effects
          |> List_.filter_map (fun eff ->
                 match eff with
                 | SourceToReturn -> None
                 | ParamToReturn _ | ParamFieldToReturn _ -> Some eff)
        in
        let effects =
          propagation_effects
          |> List_.map (reconstruct_effect psig.params)
          |> Effects.of_list
        in
        let signature = { Signature.params; effects } in
        let ext_sig = { sig_ = signature; arity = psig.arity } in
        add_signature acc fn_id ext_sig)
      db sigs
  in
  Log.info (fun m ->
      m "INTERFILE: Imported %d signatures from %s" (List.length sigs) input_path);
  db

let merge_databases (db1 : signature_database) (db2 : signature_database) :
    signature_database =
  let merged_sigs =
    FunctionMap.union
      (fun _fn_id sigs1 sigs2 -> Some (SignatureSet.union sigs1 sigs2))
      db1.signatures db2.signatures
  in
  {
    signatures = merged_sigs;
    object_mappings = db1.object_mappings @ db2.object_mappings;
  }
