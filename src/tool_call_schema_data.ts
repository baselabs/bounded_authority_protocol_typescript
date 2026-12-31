// Validation keywords in the CallToolRequestParams closure of the pinned MCP schema.
// Source SHA-256: ef70b61f99b6d2e5e3b46863822eab08dff6a45bedc7a08914e0e5b133f40203.
// Description and format annotations are omitted.
import type { Definition } from "./tool_call_schema.js";

/** @internal */
export const definitions: Readonly<Record<string, Definition>> = {
  "Annotations": {
    "properties": {
      "audience": {
        "items": {
          "$ref": "Role"
        },
        "type": "array"
      },
      "lastModified": {
        "type": "string"
      },
      "priority": {
        "maximum": 1,
        "minimum": 0,
        "type": "number"
      }
    },
    "type": "object"
  },
  "AudioContent": {
    "properties": {
      "_meta": {
        "$ref": "MetaObject"
      },
      "annotations": {
        "$ref": "Annotations"
      },
      "data": {
        "type": "string"
      },
      "mimeType": {
        "type": "string"
      },
      "type": {
        "const": "audio",
        "type": "string"
      }
    },
    "required": [
      "data",
      "mimeType",
      "type"
    ],
    "type": "object"
  },
  "BlobResourceContents": {
    "properties": {
      "_meta": {
        "$ref": "MetaObject"
      },
      "blob": {
        "type": "string"
      },
      "mimeType": {
        "type": "string"
      },
      "uri": {
        "type": "string"
      }
    },
    "required": [
      "blob",
      "uri"
    ],
    "type": "object"
  },
  "CallToolRequestParams": {
    "properties": {
      "_meta": {
        "$ref": "RequestMetaObject"
      },
      "arguments": {
        "additionalProperties": {},
        "type": "object"
      },
      "inputResponses": {
        "$ref": "InputResponses"
      },
      "name": {
        "type": "string"
      },
      "requestState": {
        "type": "string"
      }
    },
    "required": [
      "_meta",
      "name"
    ],
    "type": "object"
  },
  "ClientCapabilities": {
    "properties": {
      "elicitation": {
        "properties": {
          "form": {
            "$ref": "JSONObject"
          },
          "url": {
            "$ref": "JSONObject"
          }
        },
        "type": "object"
      },
      "experimental": {
        "additionalProperties": {
          "$ref": "JSONObject"
        },
        "type": "object"
      },
      "extensions": {
        "additionalProperties": {
          "$ref": "JSONObject"
        },
        "type": "object"
      },
      "roots": {
        "properties": {},
        "type": "object"
      },
      "sampling": {
        "properties": {
          "context": {
            "$ref": "JSONObject"
          },
          "tools": {
            "$ref": "JSONObject"
          }
        },
        "type": "object"
      }
    },
    "type": "object"
  },
  "ContentBlock": {
    "anyOf": [
      {
        "$ref": "TextContent"
      },
      {
        "$ref": "ImageContent"
      },
      {
        "$ref": "AudioContent"
      },
      {
        "$ref": "ResourceLink"
      },
      {
        "$ref": "EmbeddedResource"
      }
    ]
  },
  "CreateMessageResult": {
    "properties": {
      "_meta": {
        "$ref": "MetaObject"
      },
      "content": {
        "anyOf": [
          {
            "$ref": "TextContent"
          },
          {
            "$ref": "ImageContent"
          },
          {
            "$ref": "AudioContent"
          },
          {
            "$ref": "ToolUseContent"
          },
          {
            "$ref": "ToolResultContent"
          },
          {
            "items": {
              "$ref": "SamplingMessageContentBlock"
            },
            "type": "array"
          }
        ]
      },
      "model": {
        "type": "string"
      },
      "role": {
        "$ref": "Role"
      },
      "stopReason": {
        "type": "string"
      }
    },
    "required": [
      "content",
      "model",
      "role"
    ],
    "type": "object"
  },
  "ElicitResult": {
    "properties": {
      "action": {
        "enum": [
          "accept",
          "cancel",
          "decline"
        ],
        "type": "string"
      },
      "content": {
        "additionalProperties": {
          "anyOf": [
            {
              "items": {
                "type": "string"
              },
              "type": "array"
            },
            {
              "type": [
                "string",
                "integer",
                "boolean"
              ]
            }
          ]
        },
        "type": "object"
      }
    },
    "required": [
      "action"
    ],
    "type": "object"
  },
  "EmbeddedResource": {
    "properties": {
      "_meta": {
        "$ref": "MetaObject"
      },
      "annotations": {
        "$ref": "Annotations"
      },
      "resource": {
        "anyOf": [
          {
            "$ref": "TextResourceContents"
          },
          {
            "$ref": "BlobResourceContents"
          }
        ]
      },
      "type": {
        "const": "resource",
        "type": "string"
      }
    },
    "required": [
      "resource",
      "type"
    ],
    "type": "object"
  },
  "Icon": {
    "properties": {
      "mimeType": {
        "type": "string"
      },
      "sizes": {
        "items": {
          "type": "string"
        },
        "type": "array"
      },
      "src": {
        "type": "string"
      },
      "theme": {
        "enum": [
          "dark",
          "light"
        ],
        "type": "string"
      }
    },
    "required": [
      "src"
    ],
    "type": "object"
  },
  "ImageContent": {
    "properties": {
      "_meta": {
        "$ref": "MetaObject"
      },
      "annotations": {
        "$ref": "Annotations"
      },
      "data": {
        "type": "string"
      },
      "mimeType": {
        "type": "string"
      },
      "type": {
        "const": "image",
        "type": "string"
      }
    },
    "required": [
      "data",
      "mimeType",
      "type"
    ],
    "type": "object"
  },
  "Implementation": {
    "properties": {
      "description": {
        "type": "string"
      },
      "icons": {
        "items": {
          "$ref": "Icon"
        },
        "type": "array"
      },
      "name": {
        "type": "string"
      },
      "title": {
        "type": "string"
      },
      "version": {
        "type": "string"
      },
      "websiteUrl": {
        "type": "string"
      }
    },
    "required": [
      "name",
      "version"
    ],
    "type": "object"
  },
  "InputResponse": {
    "anyOf": [
      {
        "$ref": "CreateMessageResult"
      },
      {
        "$ref": "ListRootsResult"
      },
      {
        "$ref": "ElicitResult"
      }
    ]
  },
  "InputResponses": {
    "additionalProperties": {
      "$ref": "InputResponse"
    },
    "type": "object"
  },
  "JSONObject": {
    "additionalProperties": {
      "$ref": "JSONValue"
    },
    "type": "object"
  },
  "JSONValue": {
    "anyOf": [
      {
        "$ref": "JSONObject"
      },
      {
        "items": {
          "$ref": "JSONValue"
        },
        "type": "array"
      },
      {
        "type": [
          "string",
          "integer",
          "boolean"
        ]
      }
    ]
  },
  "ListRootsResult": {
    "properties": {
      "roots": {
        "items": {
          "$ref": "Root"
        },
        "type": "array"
      }
    },
    "required": [
      "roots"
    ],
    "type": "object"
  },
  "LoggingLevel": {
    "enum": [
      "alert",
      "critical",
      "debug",
      "emergency",
      "error",
      "info",
      "notice",
      "warning"
    ],
    "type": "string"
  },
  "MetaObject": {
    "type": "object"
  },
  "ProgressToken": {
    "type": [
      "string",
      "integer"
    ]
  },
  "RequestMetaObject": {
    "properties": {
      "io.modelcontextprotocol/clientCapabilities": {
        "$ref": "ClientCapabilities"
      },
      "io.modelcontextprotocol/clientInfo": {
        "$ref": "Implementation"
      },
      "io.modelcontextprotocol/logLevel": {
        "$ref": "LoggingLevel"
      },
      "io.modelcontextprotocol/protocolVersion": {
        "type": "string"
      },
      "progressToken": {
        "$ref": "ProgressToken"
      }
    },
    "required": [
      "io.modelcontextprotocol/clientCapabilities",
      "io.modelcontextprotocol/protocolVersion"
    ],
    "type": "object"
  },
  "ResourceLink": {
    "properties": {
      "_meta": {
        "$ref": "MetaObject"
      },
      "annotations": {
        "$ref": "Annotations"
      },
      "description": {
        "type": "string"
      },
      "icons": {
        "items": {
          "$ref": "Icon"
        },
        "type": "array"
      },
      "mimeType": {
        "type": "string"
      },
      "name": {
        "type": "string"
      },
      "size": {
        "type": "integer"
      },
      "title": {
        "type": "string"
      },
      "type": {
        "const": "resource_link",
        "type": "string"
      },
      "uri": {
        "type": "string"
      }
    },
    "required": [
      "name",
      "type",
      "uri"
    ],
    "type": "object"
  },
  "Role": {
    "enum": [
      "assistant",
      "user"
    ],
    "type": "string"
  },
  "Root": {
    "properties": {
      "_meta": {
        "$ref": "MetaObject"
      },
      "name": {
        "type": "string"
      },
      "uri": {
        "type": "string"
      }
    },
    "required": [
      "uri"
    ],
    "type": "object"
  },
  "SamplingMessageContentBlock": {
    "anyOf": [
      {
        "$ref": "TextContent"
      },
      {
        "$ref": "ImageContent"
      },
      {
        "$ref": "AudioContent"
      },
      {
        "$ref": "ToolUseContent"
      },
      {
        "$ref": "ToolResultContent"
      }
    ]
  },
  "TextContent": {
    "properties": {
      "_meta": {
        "$ref": "MetaObject"
      },
      "annotations": {
        "$ref": "Annotations"
      },
      "text": {
        "type": "string"
      },
      "type": {
        "const": "text",
        "type": "string"
      }
    },
    "required": [
      "text",
      "type"
    ],
    "type": "object"
  },
  "TextResourceContents": {
    "properties": {
      "_meta": {
        "$ref": "MetaObject"
      },
      "mimeType": {
        "type": "string"
      },
      "text": {
        "type": "string"
      },
      "uri": {
        "type": "string"
      }
    },
    "required": [
      "text",
      "uri"
    ],
    "type": "object"
  },
  "ToolResultContent": {
    "properties": {
      "_meta": {
        "$ref": "MetaObject"
      },
      "content": {
        "items": {
          "$ref": "ContentBlock"
        },
        "type": "array"
      },
      "isError": {
        "type": "boolean"
      },
      "structuredContent": {},
      "toolUseId": {
        "type": "string"
      },
      "type": {
        "const": "tool_result",
        "type": "string"
      }
    },
    "required": [
      "content",
      "toolUseId",
      "type"
    ],
    "type": "object"
  },
  "ToolUseContent": {
    "properties": {
      "_meta": {
        "$ref": "MetaObject"
      },
      "id": {
        "type": "string"
      },
      "input": {
        "additionalProperties": {},
        "type": "object"
      },
      "name": {
        "type": "string"
      },
      "type": {
        "const": "tool_use",
        "type": "string"
      }
    },
    "required": [
      "id",
      "input",
      "name",
      "type"
    ],
    "type": "object"
  }
};
