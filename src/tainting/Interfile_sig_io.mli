(** Interfile taint signature import/export.
 *
 * Supports serializing and deserializing taint signatures to/from JSON
 * for cross-file analysis coordination. Uses a simplified portable format
 * that captures taint-through semantics (which params flow to return).
 *)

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

val export_signatures :
  Shape_and_sig.signature_database -> string -> string -> unit
(** [export_signatures db source_file output_path] writes the signature
    database to a JSON file at [output_path]. [source_file] is recorded
    as metadata. *)

val import_signatures : string -> Shape_and_sig.signature_database
(** [import_signatures input_path] loads signatures from a JSON file
    and reconstructs a signature database with synthetic taint effects. *)

val merge_databases :
  Shape_and_sig.signature_database ->
  Shape_and_sig.signature_database ->
  Shape_and_sig.signature_database
(** [merge_databases db1 db2] combines two signature databases. *)
