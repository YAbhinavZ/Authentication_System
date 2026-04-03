import mongoose from "mongoose";
const userSchema = new mongoose.Schema(
    {
        username : {
            type : String,
            required : [true,"Username is required"],
            unique : [true,"Username must be  unique"]
        },
        email : {
            type : String,
            required : [true,"email is required"],
            unique :[true,"email must be unique"]
        },
        password : {
            type : String,
            required : [true,"password is required "],
            unique : [true,"password must be unique "]
        },
        otp: {
            type: String, // Store the OTP as a string
          },
          otpExpires: {
            type: Date, // Store the expiration time of the OTP
          },

    },{
        timestamps : true
    }
)
export const userModel = mongoose.model("users",userSchema);